//! Local, reversible redaction for prompts and conversation replays.

mod mirror;
#[doc(hidden)]
pub mod platform;
#[cfg(feature = "python")]
mod python;
mod scanner;

pub use mirror::replay_path;

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, OsRng, Payload, rand_core::RngCore},
};
use regex::Regex;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::{fmt, path::Path, str::FromStr, sync::LazyLock, time::Duration};
use zeroize::Zeroizing;

const PREFIX: &str = "[[CONVO_SAFE:";
const ESCAPE: &str = "[[CONVO_SAFE:literal]]";
static MARKER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"\[\[CONVO_SAFE:(?:literal|v1:\{"REDACTED":"([A-Z_]+)","#,
        r#""SESSIONID":([1-9][0-9]{0,18}),"CONTENTID":([1-9][0-9]{0,18}),"#,
        r#""TAG":"([0-9a-f]{64})"\})\]\]"#
    ))
    .expect("static placeholder grammar")
});

pub type SessionId = i64;

/// Options for automatic detection. Explicit mappings and replay are independent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedactionOptions {
    /// Replace detected email addresses as complete spans.
    pub redact_email: bool,
    /// Replace bare 9+ digit numeric identifiers (run/job/account IDs) that
    /// trigger upstream sensitive-info guardrails such as OpenRouter's 403.
    pub redact_long_ids: bool,
}
type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SecretType {
    Phone,
    Credential,
    PrivateKey,
    Bearer,
    Email,
    Ssn,
    CreditCard,
    BankRouting,
    BankAccount,
    IpAddress,
    PersonName,
    Address,
    NumericId,
}

impl SecretType {
    fn name(self) -> &'static str {
        match self {
            Self::Phone => "PHONE",
            Self::Credential => "CREDENTIAL",
            Self::PrivateKey => "PRIVATE_KEY",
            Self::Bearer => "BEARER",
            Self::Email => "EMAIL",
            Self::Ssn => "SSN",
            Self::CreditCard => "CREDIT_CARD",
            Self::BankRouting => "BANK_ROUTING",
            Self::BankAccount => "BANK_ACCOUNT",
            Self::IpAddress => "IP_ADDRESS",
            Self::PersonName => "PERSON_NAME",
            Self::Address => "ADDRESS",
            Self::NumericId => "NUMERIC_ID",
        }
    }
}

impl FromStr for SecretType {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        match text {
            "PHONE" => Ok(Self::Phone),
            "CREDENTIAL" => Ok(Self::Credential),
            "PRIVATE_KEY" => Ok(Self::PrivateKey),
            "BEARER" => Ok(Self::Bearer),
            "EMAIL" => Ok(Self::Email),
            "SSN" => Ok(Self::Ssn),
            "CREDIT_CARD" => Ok(Self::CreditCard),
            "BANK_ROUTING" => Ok(Self::BankRouting),
            "BANK_ACCOUNT" => Ok(Self::BankAccount),
            "IP_ADDRESS" => Ok(Self::IpAddress),
            "PERSON_NAME" => Ok(Self::PersonName),
            "ADDRESS" => Ok(Self::Address),
            "NUMERIC_ID" => Ok(Self::NumericId),
            _ => Err(Error::InvalidType),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    Storage,
    InvalidKey,
    UnknownSession,
    InvalidType,
    InvalidSecret,
    CorruptRecord,
    Entropy,
    InvalidMirror,
    SessionFinalized,
    OutputLimit,
    InvalidMarker,
    InvalidJson,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Storage => "Keybox storage operation failed",
            Self::InvalidKey => "Keybox requires its original 32-byte master key",
            Self::UnknownSession => "unknown session ID",
            Self::InvalidType => "unknown secret type",
            Self::InvalidSecret => "secret must not be empty",
            Self::CorruptRecord => "Keybox record authentication failed",
            Self::Entropy => "system randomness unavailable",
            Self::InvalidMirror => "replay database does not match this session",
            Self::SessionFinalized => "session replay is finalized",
            Self::OutputLimit => "restored message exceeds output capacity",
            Self::InvalidMarker => "redacted text contains an invalid or unresolved placeholder",
            Self::InvalidJson => "input is not valid JSON",
        })
    }
}

/// One-way keyless redaction: replaces detected sensitive spans with JSON-safe
/// `[REDACTED:<KIND>]` tokens without any Keybox, sidecar, or master key.
pub fn redact_one_way(input: &str, options: RedactionOptions) -> String {
    redact_one_way_field(None, input, options)
}

fn redact_one_way_field(field_key: Option<&str>, input: &str, options: RedactionOptions) -> String {
    let spans = scanner::matches_field(field_key, input, options);
    if spans.is_empty() {
        return input.to_owned();
    }
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0;
    for (start, end, kind) in spans {
        result.push_str(&input[cursor..start]);
        result.push_str("[REDACTED:");
        result.push_str(kind.name());
        result.push(']');
        cursor = end;
    }
    result.push_str(&input[cursor..]);
    result
}

/// One-way keyless JSON-aware redaction: walks parsed JSON values so string
/// values are safely escaped and sensitive JSON numbers (such as phone numbers
/// or long IDs) become valid JSON string placeholders instead of corrupting
/// JSON syntax.
pub fn redact_json_one_way(input: &str, options: RedactionOptions) -> Result<String> {
    let mut value: serde_json::Value =
        serde_json::from_str(input).map_err(|_| Error::InvalidJson)?;
    redact_json_value_one_way(None, &mut value, options);
    serde_json::to_string(&value).map_err(|_| Error::InvalidJson)
}

fn redact_json_value_one_way(
    field_key: Option<&str>,
    value: &mut serde_json::Value,
    options: RedactionOptions,
) {
    match value {
        serde_json::Value::String(text) => {
            *text = redact_one_way_field(field_key, text, options);
        }
        serde_json::Value::Number(num) => {
            let raw = num.to_string();
            if !scanner::matches_field(field_key, &raw, options).is_empty() {
                *value = serde_json::Value::String(redact_one_way_field(field_key, &raw, options));
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value_one_way(field_key, item, options);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, entry) in map.iter_mut() {
                redact_json_value_one_way(Some(key.as_str()), entry, options);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) => {}
    }
}

impl std::error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

struct Keys {
    cipher: XChaCha20Poly1305,
    lookup: Zeroizing<[u8; 32]>,
    marker: Zeroizing<[u8; 32]>,
}

impl Keys {
    fn new(master: &[u8; 32], namespace: &[u8; 32]) -> Self {
        let isolated = Zeroizing::new(blake3::keyed_hash(master, namespace).as_bytes().to_owned());
        let cipher = Zeroizing::new(blake3::derive_key(
            "convo safe v1 record encryption",
            &*isolated,
        ));
        Self {
            cipher: XChaCha20Poly1305::new((&*cipher).into()),
            lookup: Zeroizing::new(blake3::derive_key(
                "convo safe v1 record lookup",
                &*isolated,
            )),
            marker: Zeroizing::new(blake3::derive_key(
                "convo safe v1 placeholder authentication",
                &*isolated,
            )),
        }
    }

    fn verifier(&self) -> blake3::Hash {
        blake3::keyed_hash(&self.lookup, b"convo safe v1 Keybox verifier")
    }

    fn fingerprint(&self, session: SessionId, kind: SecretType, secret: &str) -> blake3::Hash {
        let mut hasher = blake3::Hasher::new_keyed(&self.lookup);
        hasher.update(&session.to_be_bytes());
        hasher.update(kind.name().as_bytes());
        hasher.update(b"\0");
        hasher.update(secret.as_bytes());
        hasher.finalize()
    }

    fn encrypt(&self, identity: &str, secret: &str) -> Result<Vec<u8>> {
        let mut nonce = XNonce::default();
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::Entropy)?;
        let ciphertext = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: secret.as_bytes(),
                    aad: identity.as_bytes(),
                },
            )
            .map_err(|_| Error::InvalidSecret)?;
        let mut record = nonce.to_vec();
        record.extend(ciphertext);
        Ok(record)
    }

    fn decrypt(&self, identity: &str, record: &[u8]) -> Result<Zeroizing<String>> {
        let (nonce, ciphertext) = record.split_at_checked(24).ok_or(Error::CorruptRecord)?;
        let plaintext = self
            .cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: identity.as_bytes(),
                },
            )
            .map_err(|_| Error::CorruptRecord)?;
        String::from_utf8(plaintext)
            .map(Zeroizing::new)
            .map_err(|_| Error::CorruptRecord)
    }
}

fn identity(
    session: SessionId,
    content: i64,
    kind: SecretType,
    fingerprint: &blake3::Hash,
) -> String {
    format!(
        "{session}:{content}:{}:{}",
        kind.name(),
        fingerprint.to_hex()
    )
}

const SCHEMA: &str =
    "CREATE TABLE IF NOT EXISTS keybox (id INTEGER PRIMARY KEY CHECK (id = 1), namespace BLOB NOT NULL, verifier BLOB NOT NULL);
     CREATE TABLE IF NOT EXISTS sessions (id INTEGER PRIMARY KEY AUTOINCREMENT);
     CREATE TABLE IF NOT EXISTS entries (
         session INTEGER NOT NULL REFERENCES sessions(id),
         content INTEGER NOT NULL,
         kind TEXT NOT NULL,
         fingerprint BLOB NOT NULL,
         record BLOB NOT NULL,
         PRIMARY KEY (session, content),
         UNIQUE (session, fingerprint)
     );
     CREATE TABLE IF NOT EXISTS replay_owner (id INTEGER PRIMARY KEY CHECK (id = 1), session INTEGER NOT NULL REFERENCES sessions(id));
     CREATE TABLE IF NOT EXISTS replay_end (session INTEGER PRIMARY KEY REFERENCES sessions(id), tag BLOB NOT NULL);";

fn metadata(db: &Connection) -> Result<Option<([u8; 32], [u8; 32])>> {
    Ok(db
        .query_row(
            "SELECT namespace, verifier FROM keybox WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?)
}

/// An authenticated encrypted store. Keep the high-entropy master key in a separate secret store.
pub struct Keybox {
    db: Connection,
    keys: Keys,
    replay_session: Option<SessionId>,
    replay_sidecar_id: Option<blake3::Hash>,
}

impl Keybox {
    /// Open an existing Keybox or create it with the supplied 32-byte master key.
    pub fn open(path: impl AsRef<Path>, master: &[u8; 32]) -> Result<Self> {
        let mut db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.pragma_update(None, "foreign_keys", true)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        if mirror::owner(&tx)?.is_some() {
            return Err(Error::InvalidMirror);
        }
        let metadata = metadata(&tx)?;
        let namespace = if let Some((namespace, _)) = metadata {
            namespace
        } else {
            let mut namespace = [0u8; 32];
            OsRng
                .try_fill_bytes(&mut namespace)
                .map_err(|_| Error::Entropy)?;
            namespace
        };
        let keys = Keys::new(master, &namespace);
        let check = keys.verifier();
        if let Some((_, verifier)) = metadata {
            if blake3::Hash::from_bytes(verifier) != check {
                return Err(Error::InvalidKey);
            }
        } else {
            tx.execute(
                "INSERT INTO keybox VALUES (1, ?, ?)",
                params![namespace, check.as_bytes()],
            )?;
        }
        tx.commit()?;
        Ok(Self {
            db,
            keys,
            replay_session: None,
            replay_sidecar_id: None,
        })
    }

    /// Allocate a stable, monotonically increasing session ID.
    pub fn create_session(&mut self) -> Result<SessionId> {
        if self.replay_session.is_some() {
            return Err(Error::InvalidMirror);
        }
        self.db.execute("INSERT INTO sessions DEFAULT VALUES", [])?;
        Ok(self.db.last_insert_rowid())
    }

    /// Obtain a placeholder for this exact secret and type within a session.
    pub fn get_or_create(
        &mut self,
        session: SessionId,
        kind: SecretType,
        secret: &str,
    ) -> Result<String> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        writable_session(&tx, &self.keys, self.replay_session, session)?;
        let placeholder = insert(&tx, &self.keys, session, kind, secret)?;
        tx.commit()?;
        Ok(placeholder)
    }

    /// Replace recognized secrets. A failed storage operation produces no prompt output.
    pub fn redact(&mut self, session: SessionId, input: &str) -> Result<String> {
        self.redact_with_options(session, input, RedactionOptions::default())
    }

    /// Replace recognized secrets using caller-selected detectors.
    pub fn redact_with_options(
        &mut self,
        session: SessionId,
        input: &str,
        options: RedactionOptions,
    ) -> Result<String> {
        self.redact_text(session, input, options, false)
    }

    /// Redact new values in a model response while preserving authentic placeholders.
    /// Reject unresolved markers before returning any output.
    pub fn redact_model_text(
        &mut self,
        session: SessionId,
        input: &str,
        options: RedactionOptions,
    ) -> Result<String> {
        self.redact_text(session, input, options, true)
    }

    /// JSON-aware reversible redaction: walks parsed JSON values inside a single
    /// transaction so placeholders inside strings are properly JSON-escaped and
    /// sensitive JSON numbers become valid JSON string placeholders.
    pub fn redact_json(
        &mut self,
        session: SessionId,
        input: &str,
        options: RedactionOptions,
    ) -> Result<String> {
        let mut value: serde_json::Value =
            serde_json::from_str(input).map_err(|_| Error::InvalidJson)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        writable_session(&tx, &self.keys, self.replay_session, session)?;
        redact_json_value_keybox(&tx, &self.keys, session, None, &mut value, options)?;
        tx.commit()?;
        serde_json::to_string(&value).map_err(|_| Error::InvalidJson)
    }

    fn redact_text(
        &mut self,
        session: SessionId,
        input: &str,
        options: RedactionOptions,
        preserve: bool,
    ) -> Result<String> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        writable_session(&tx, &self.keys, self.replay_session, session)?;
        let mut result = String::with_capacity(input.len());
        let mut cursor = 0;
        if preserve {
            for marker in MARKER.captures_iter(input) {
                let whole = marker.get(0).expect("capture zero");
                let gap = &input[cursor..whole.start()];
                reject_raw_marker(gap)?;
                if whole.as_str() != ESCAPE
                    && restore_marker(&tx, &self.keys, session, &marker, usize::MAX)?.is_none()
                {
                    return Err(Error::InvalidMarker);
                }
                redact_fragment(&tx, &self.keys, session, gap, options, &mut result)?;
                result.push_str(whole.as_str());
                cursor = whole.end();
            }
            reject_raw_marker(&input[cursor..])?;
        }
        redact_fragment(
            &tx,
            &self.keys,
            session,
            &input[cursor..],
            options,
            &mut result,
        )?;
        tx.commit()?;
        Ok(result)
    }

    /// Validate saved placeholders without returning any restored plaintext.
    pub fn validate_references(&self, session: SessionId, input: &str) -> Result<()> {
        require_scope(self.replay_session, session)?;
        let read = self.db.unchecked_transaction()?;
        require_session(&read, session)?;
        let mut cursor = 0;
        for marker in MARKER.captures_iter(input) {
            let whole = marker.get(0).expect("capture zero");
            reject_raw_marker(&input[cursor..whole.start()])?;
            if whole.as_str() != ESCAPE
                && restore_marker(&read, &self.keys, session, &marker, usize::MAX)?.is_none()
            {
                return Err(Error::InvalidMarker);
            }
            cursor = whole.end();
        }
        reject_raw_marker(&input[cursor..])?;
        read.commit()?;
        Ok(())
    }

    /// Restore exact, authenticated markers for this session. Call only on a trusted replay path.
    pub fn restore(&self, session: SessionId, input: &str) -> Result<String> {
        self.restore_with_limit(session, input, usize::MAX)
    }

    /// Restore a replay while bounding the decoded response by its UTF-8 byte length.
    pub fn restore_with_limit(
        &self,
        session: SessionId,
        input: &str,
        max_bytes: usize,
    ) -> Result<String> {
        self.restore_text(session, input, max_bytes, false)
    }

    /// Restore a saved transcript and fail on malformed, unknown or foreign markers.
    pub fn restore_strict(
        &self,
        session: SessionId,
        input: &str,
        max_bytes: usize,
    ) -> Result<String> {
        self.restore_text(session, input, max_bytes, true)
    }

    fn restore_text(
        &self,
        session: SessionId,
        input: &str,
        max_bytes: usize,
        strict: bool,
    ) -> Result<String> {
        require_scope(self.replay_session, session)?;
        require_session(&self.db, session)?;
        let mut result = Zeroizing::new(String::with_capacity(input.len().min(max_bytes)));
        let mut cursor = 0;
        for marker in MARKER.captures_iter(input) {
            let whole = marker.get(0).expect("capture zero");
            let gap = &input[cursor..whole.start()];
            if strict {
                reject_raw_marker(gap)?;
            }
            push_limited(&mut result, gap, max_bytes)?;
            cursor = whole.end();
            if whole.as_str() == ESCAPE {
                push_limited(&mut result, PREFIX, max_bytes)?;
            } else if let Some(secret) = restore_marker(
                &self.db,
                &self.keys,
                session,
                &marker,
                max_bytes - result.len(),
            )? {
                push_limited(&mut result, &secret, max_bytes)?;
            } else if strict {
                return Err(Error::InvalidMarker);
            } else {
                push_limited(&mut result, whole.as_str(), max_bytes)?;
            }
        }
        if strict {
            reject_raw_marker(&input[cursor..])?;
        }
        push_limited(&mut result, &input[cursor..], max_bytes)?;
        Ok(std::mem::take(&mut *result))
    }
}

fn restore_marker(
    db: &Connection,
    keys: &Keys,
    session: SessionId,
    marker: &regex::Captures<'_>,
    available: usize,
) -> Result<Option<Zeroizing<String>>> {
    let (Ok(kind), Ok(marker_session), Ok(content), Ok(tag)) = (
        marker[1].parse::<SecretType>(),
        marker[2].parse::<SessionId>(),
        marker[3].parse::<i64>(),
        blake3::Hash::from_hex(&marker[4]),
    ) else {
        return Ok(None);
    };
    if marker_session != session {
        return Ok(None);
    }
    let entry: Option<([u8; 32], usize)> = db.query_row(
            "SELECT fingerprint, length(record) FROM entries WHERE session = ? AND content = ? AND kind = ?",
            params![session, content, kind.name()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
    let Some((fingerprint, record_len)) = entry else {
        return Ok(None);
    };
    let identity = identity(
        session,
        content,
        kind,
        &blake3::Hash::from_bytes(fingerprint),
    );
    if blake3::keyed_hash(&keys.marker, identity.as_bytes()) != tag {
        return Ok(None);
    }
    let secret_len = record_len
        .checked_sub(24 + 16)
        .ok_or(Error::CorruptRecord)?;
    if secret_len > available {
        return Err(Error::OutputLimit);
    }
    let record: Vec<u8> = db
        .query_row(
            "SELECT record FROM entries WHERE session = ? AND content = ? AND fingerprint = ?",
            params![session, content, fingerprint],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(Error::CorruptRecord)?;
    keys.decrypt(&identity, &record).map(Some)
}

fn reject_raw_marker(text: &str) -> Result<()> {
    if text.contains(PREFIX) {
        Err(Error::InvalidMarker)
    } else {
        Ok(())
    }
}

fn require_scope(owner: Option<SessionId>, session: SessionId) -> Result<()> {
    if owner.is_some_and(|owner| owner != session) {
        Err(Error::UnknownSession)
    } else {
        Ok(())
    }
}

fn writable_session(
    db: &Connection,
    keys: &Keys,
    owner: Option<SessionId>,
    session: SessionId,
) -> Result<()> {
    require_scope(owner, session)?;
    require_session(db, session)?;
    if owner.is_some() && mirror::is_finalized(db, keys, session, mirror::tail(db, session)?)? {
        return Err(Error::SessionFinalized);
    }
    Ok(())
}

fn redact_fragment(
    tx: &Transaction<'_>,
    keys: &Keys,
    session: SessionId,
    input: &str,
    options: RedactionOptions,
    result: &mut String,
) -> Result<()> {
    let mut cursor = 0;
    for (start, end, kind) in scanner::matches(input, options) {
        result.push_str(&input[cursor..start].replace(PREFIX, ESCAPE));
        result.push_str(&insert(tx, keys, session, kind, &input[start..end])?);
        cursor = end;
    }
    result.push_str(&input[cursor..].replace(PREFIX, ESCAPE));
    Ok(())
}

fn redact_fragment_field(
    tx: &Transaction<'_>,
    keys: &Keys,
    session: SessionId,
    field_key: Option<&str>,
    input: &str,
    options: RedactionOptions,
    result: &mut String,
) -> Result<()> {
    let mut cursor = 0;
    for (start, end, kind) in scanner::matches_field(field_key, input, options) {
        result.push_str(&input[cursor..start].replace(PREFIX, ESCAPE));
        result.push_str(&insert(tx, keys, session, kind, &input[start..end])?);
        cursor = end;
    }
    result.push_str(&input[cursor..].replace(PREFIX, ESCAPE));
    Ok(())
}

fn redact_json_value_keybox(
    tx: &Transaction<'_>,
    keys: &Keys,
    session: SessionId,
    field_key: Option<&str>,
    value: &mut serde_json::Value,
    options: RedactionOptions,
) -> Result<()> {
    match value {
        serde_json::Value::String(text) => {
            let mut out = String::with_capacity(text.len());
            redact_fragment_field(tx, keys, session, field_key, text, options, &mut out)?;
            *text = out;
        }
        serde_json::Value::Number(num) => {
            let raw = num.to_string();
            if !scanner::matches_field(field_key, &raw, options).is_empty() {
                let mut out = String::with_capacity(raw.len());
                redact_fragment_field(tx, keys, session, field_key, &raw, options, &mut out)?;
                *value = serde_json::Value::String(out);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value_keybox(tx, keys, session, field_key, item, options)?;
            }
        }
        serde_json::Value::Object(map) => {
            for (key, entry) in map.iter_mut() {
                redact_json_value_keybox(tx, keys, session, Some(key.as_str()), entry, options)?;
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) => {}
    }
    Ok(())
}

fn push_limited(result: &mut String, text: &str, limit: usize) -> Result<()> {
    if text.len() > limit - result.len() {
        return Err(Error::OutputLimit);
    }
    result.push_str(text);
    Ok(())
}

fn require_session(db: &Connection, session: SessionId) -> Result<()> {
    let exists: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sessions WHERE id = ?)",
        [session],
        |row| row.get(0),
    )?;
    if exists {
        Ok(())
    } else {
        Err(Error::UnknownSession)
    }
}

fn insert(
    tx: &Transaction<'_>,
    keys: &Keys,
    session: SessionId,
    kind: SecretType,
    secret: &str,
) -> Result<String> {
    if secret.is_empty() {
        return Err(Error::InvalidSecret);
    }
    let fingerprint = keys.fingerprint(session, kind, secret);
    let existing = tx
        .query_row(
            "SELECT content FROM entries WHERE session = ? AND fingerprint = ?",
            params![session, fingerprint.as_bytes()],
            |row| row.get::<_, i64>(0),
        )
        .optional()?;
    let content = if let Some(content) = existing {
        content
    } else {
        let previous: i64 = tx.query_row(
            "SELECT COALESCE(MAX(content), 0) FROM entries WHERE session = ?",
            [session],
            |row| row.get(0),
        )?;
        let content = previous.checked_add(1).ok_or(Error::Storage)?;
        let record = keys.encrypt(&identity(session, content, kind, &fingerprint), secret)?;
        tx.execute(
            "INSERT INTO entries VALUES (?, ?, ?, ?, ?)",
            params![
                session,
                content,
                kind.name(),
                fingerprint.as_bytes(),
                record
            ],
        )?;
        content
    };
    let tag = blake3::keyed_hash(
        &keys.marker,
        identity(session, content, kind, &fingerprint).as_bytes(),
    );
    Ok(format!(
        r#"{PREFIX}v1:{{"REDACTED":"{}","SESSIONID":{session},"CONTENTID":{content},"TAG":"{tag}"}}]]"#,
        kind.name(),
        tag = tag.to_hex(),
    ))
}
