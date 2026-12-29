use convo_safe::{Keybox, RedactionOptions, SecretType, redact_json_one_way, redact_one_way};

const EMAIL: RedactionOptions = RedactionOptions {
    redact_email: true,
    redact_long_ids: false,
};
const GUARDRAIL: RedactionOptions = RedactionOptions {
    redact_email: true,
    redact_long_ids: true,
};
const KEY: [u8; 32] = [48; 32];

fn check_spans(prefix: &str, cases: &[(&str, SecretType)], separator: &str, suffix: &str) {
    let mut keybox = Keybox::open(":memory:", &KEY).unwrap();
    let session = keybox.create_session().unwrap();
    let values: Vec<_> = cases.iter().map(|(value, _)| *value).collect();
    let prompt = format!("{prefix}{}{suffix}", values.join(separator));
    let redacted = keybox.redact_with_options(session, &prompt, EMAIL).unwrap();
    let markers: Vec<_> = cases
        .iter()
        .map(|(value, kind)| keybox.get_or_create(session, *kind, value).unwrap())
        .collect();
    assert_eq!(
        redacted,
        format!("{prefix}{}{suffix}", markers.join(separator))
    );
    for value in values {
        assert!(!redacted.contains(value), "unredacted value: {value}");
    }
    assert_eq!(keybox.restore(session, &redacted).unwrap(), prompt);
}

#[test]
fn email_and_phone_survive_punctuation_and_repeated_values() {
    use SecretType::{Email, Phone};

    check_spans(
        "Contact these fixtures (",
        &[
            ("name+tag@dept.example.org", Email),
            ("(555)124-4856", Phone),
            ("914-555-0106", Phone),
            ("914.555.0107", Phone),
            ("9145550108", Phone),
            ("+1 (212) 555-0109", Phone),
            ("name+tag@dept.example.org", Email),
        ],
        "; ",
        ").",
    );
}

#[test]
fn identifies_ssn_and_checksum_valid_payment_cards() {
    use SecretType::{CreditCard, Ssn};

    check_spans(
        "Synthetic identifiers: ",
        &[
            ("123-45-6789", Ssn),
            ("4111 1111 1111 1111", CreditCard),
            ("5555-5555-5555-4444", CreditCard),
            ("378282246310005", CreditCard),
        ],
        "; ",
        ".",
    );
}

#[test]
fn identifies_ipv4_and_ipv6_without_consuming_delimiters() {
    use SecretType::IpAddress;

    check_spans("", &[("192.0.2.21", IpAddress)], "", ":443, then retry.");
    check_spans(
        "Proxy [",
        &[("2001:db8::42", IpAddress)],
        "",
        "]:443, then retry.",
    );
    check_spans("Address ", &[("::ffff:192.0.2.21", IpAddress)], "", ".");
}

#[test]
fn dotted_versions_are_not_ip_addresses() {
    let mut keybox = Keybox::open(":memory:", &KEY).unwrap();
    let session = keybox.create_session().unwrap();
    for text in [
        "version 2.2.3.3 released",
        "Version: 1.2.3.4",
        "pip install pkg==10.0.0.1",
        "pin pkg>=4.4.4.4 now",
        "tag v1.2.3.4 pushed",
        "uses: org/action@1.2.3.4",
        r#"{"version":"2.2.3.3"}"#,
        "release 3.3.12.1 shipped",
    ] {
        assert_eq!(keybox.redact(session, text).unwrap(), text, "{text}");
    }
    for text in [
        "host 139.0.0.0 down",
        "ssh 10.0.0.1",
        "server: 192.168.1.5",
        "subversion 10.0.0.1",
        "version 2.2.3.3 on host 192.0.2.21",
    ] {
        let redacted = keybox.redact(session, text).unwrap();
        assert!(redacted.contains("IP_ADDRESS"), "{text} -> {redacted}");
        let keyless = redact_one_way(text, RedactionOptions::default());
        assert!(
            keyless.contains("[REDACTED:IP_ADDRESS]"),
            "{text} -> {keyless}"
        );
    }
    assert_eq!(
        redact_one_way("pip install pkg==2.2.3.3 && tag v1.2.3.4", GUARDRAIL),
        "pip install pkg==2.2.3.3 && tag v1.2.3.4"
    );
}

#[test]
fn redacts_long_numeric_ids_when_enabled_in_both_keyless_and_keybox_modes() {
    let prompt = "gh run view 46090233388 --job 140809189079; run 139196685827 and id 840157127022; port 8080";
    // Default options keep bare numeric IDs untouched for backwards compatibility.
    assert_eq!(redact_one_way(prompt, RedactionOptions::default()), prompt);

    // With redact_long_ids enabled, 9+ digit run/job IDs redact while short numbers stay intact.
    let keyless = redact_one_way(prompt, GUARDRAIL);
    assert_eq!(
        keyless,
        "gh run view [REDACTED:NUMERIC_ID] --job [REDACTED:NUMERIC_ID]; run [REDACTED:NUMERIC_ID] and id [REDACTED:NUMERIC_ID]; port 8080"
    );
    // Phone numbers still classify as PHONE rather than generic NUMERIC_ID.
    assert_eq!(
        redact_one_way("call 2025550100 or run 46090233388", GUARDRAIL),
        "call [REDACTED:PHONE] or run [REDACTED:NUMERIC_ID]"
    );

    let mut keybox = Keybox::open(":memory:", &KEY).unwrap();
    let session = keybox.create_session().unwrap();
    let sealed = keybox
        .redact_with_options(session, prompt, GUARDRAIL)
        .unwrap();
    assert!(!sealed.contains("46090233388"));
    assert!(!sealed.contains("140809189079"));
    assert!(sealed.contains("NUMERIC_ID"));
    assert!(sealed.contains("port 8080"));
    assert_eq!(keybox.restore(session, &sealed).unwrap(), prompt);
}

#[test]
fn json_aware_redaction_preserves_valid_json_for_numbers_and_strings() {
    let raw = r#"{"identifier":2025550100,"run_id":46090233388,"limit":50,"email":"ops@example.org","cmd":"gh run view 46090233388 --job 140809189079","version":"2.2.3.3"}"#;

    // Keyless JSON mode: output parses cleanly as valid JSON.
    let keyless = redact_json_one_way(raw, GUARDRAIL).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&keyless).unwrap();
    assert_eq!(parsed["identifier"], "[REDACTED:PHONE]");
    assert_eq!(parsed["run_id"], "[REDACTED:NUMERIC_ID]");
    assert_eq!(parsed["limit"], 50);
    assert_eq!(parsed["email"], "[REDACTED:EMAIL]");
    assert_eq!(
        parsed["cmd"],
        "gh run view [REDACTED:NUMERIC_ID] --job [REDACTED:NUMERIC_ID]"
    );
    assert_eq!(parsed["version"], "2.2.3.3");

    // Keybox JSON mode: output parses cleanly as valid JSON with escaped placeholders.
    let mut keybox = Keybox::open(":memory:", &KEY).unwrap();
    let session = keybox.create_session().unwrap();
    let sealed = keybox.redact_json(session, raw, GUARDRAIL).unwrap();
    let sealed_val: serde_json::Value = serde_json::from_str(&sealed).unwrap();
    assert_eq!(sealed_val["limit"], 50);
    assert_eq!(sealed_val["version"], "2.2.3.3");
    assert!(sealed_val["identifier"].as_str().unwrap().contains("PHONE"));
    assert!(
        sealed_val["run_id"]
            .as_str()
            .unwrap()
            .contains("NUMERIC_ID")
    );
    assert_eq!(
        keybox
            .restore(session, sealed_val["identifier"].as_str().unwrap())
            .unwrap(),
        "2025550100"
    );
    assert_eq!(
        keybox
            .restore(session, sealed_val["cmd"].as_str().unwrap())
            .unwrap(),
        "gh run view 46090233388 --job 140809189079"
    );

    // Invalid JSON is rejected explicitly.
    assert!(redact_json_one_way("{not-json", GUARDRAIL).is_err());
}

#[test]
fn recognizes_contextual_name_and_address_fields() {
    use SecretType::{Address, PersonName};

    check_spans(
        "My name is ",
        &[("Ana-María O’Neil", PersonName)],
        "",
        ". Please update the record.",
    );
    check_spans(
        r#"{"full_name":""#,
        &[
            ("Ana-María O’Neil", PersonName),
            ("123 Main Street, Apt 7, Springfield", Address),
        ],
        r#"","shipping_address":""#,
        r#"","active":true}"#,
    );
    check_spans(
        "customer:\r\n  mailing_address:\t'",
        &[("London, United Kingdom", Address)],
        "",
        "'\r\n  active: true\r\n",
    );
}

#[test]
fn recognizes_honorific_names_and_standalone_addresses() {
    let mut keybox = Keybox::open(":memory:", &KEY).unwrap();
    let session = keybox.create_session().unwrap();
    let prompt = "The reviewer was Dr. Ana-María O’Neil. The record is ready.";
    let redacted = keybox.redact(session, prompt).unwrap();
    assert!(!redacted.contains("Ana-María"));
    assert!(!redacted.contains("O’Neil"));
    assert!(redacted.contains("PERSON_NAME"));
    assert!(redacted.ends_with(". The record is ready."));
    assert_eq!(keybox.restore(session, &redacted).unwrap(), prompt);

    check_spans(
        "Meet at ",
        &[("123 Main Street", SecretType::Address)],
        "",
        "; bring the envelope.",
    );
    check_spans(
        "Send mail to ",
        &[("P.O. Box 541", SecretType::Address)],
        "",
        "; use a stamp.",
    );
}

#[test]
fn preserves_benign_lookalikes() {
    let mut keybox = Keybox::open(":memory:", &KEY).unwrap();
    let session = keybox.create_session().unwrap();
    let prompt = concat!(
        "Quarterly Planning Meeting\n",
        "Project ID 123456789; serial A9145550108B; order X123-45-6789Y.\n",
        "Invalid IPv4 256.0.2.21; version 1.2.3.4.5; clock 12:34:56.\n",
        "Invalid checksum 4111 1111 1111 1112; mention @department.\n",
        "Main Street is busy; address this issue before the meeting."
    );
    let redacted = keybox.redact(session, prompt).unwrap();
    assert_eq!(redacted, prompt);
    assert_eq!(keybox.restore(session, &redacted).unwrap(), prompt);
}

#[test]
fn handles_dense_comma_separated_email_lists() {
    let mut keybox = Keybox::open(":memory:", &KEY).unwrap();
    let session = keybox.create_session().unwrap();
    let email = "synthetic.fixture+batch@example.org";
    let prompt = format!("{email},").repeat(10_000);
    let marker = keybox
        .get_or_create(session, SecretType::Email, email)
        .unwrap();
    let redacted = keybox.redact_with_options(session, &prompt, EMAIL).unwrap();
    assert_eq!(redacted.matches(&marker).count(), 10_000);
    assert_eq!(keybox.restore(session, &redacted).unwrap(), prompt);
}

#[test]
fn leaves_email_visible_by_default() {
    let mut keybox = Keybox::open(":memory:", &KEY).unwrap();
    let session = keybox.create_session().unwrap();
    for email in ["fuzzy.match@example.org", "202-555-0101.ops@example.net"] {
        assert_eq!(keybox.redact(session, email).unwrap(), email);
    }
}

#[test]
fn recognizes_labelled_routing_number() {
    let mut keybox = Keybox::open(":memory:", &KEY).unwrap();
    let session = keybox.create_session().unwrap();
    let output = keybox.redact(session, "routing_number: 110000000").unwrap();
    assert!(output.contains("BANK_ROUTING"));
    assert!(!output.contains("110000000"));
}

#[test]
fn round_trips_the_attributed_pii_fixture_corpus() {
    let mut keybox = Keybox::open(":memory:", &KEY).unwrap();
    let session = keybox.create_session().unwrap();
    for (line_number, line) in include_str!("../fixtures/pii.tsv").lines().enumerate() {
        let fields: Vec<_> = line.split('\t').collect();
        match fields.as_slice() {
            ["KEEP", text] => assert_eq!(
                keybox.redact_with_options(session, text, EMAIL).unwrap(),
                *text,
                "fixture line {}",
                line_number + 1
            ),
            [kind, value, template] => {
                let original = template.replace("{value}", value);
                let kind: SecretType = kind.parse().unwrap();
                let actual = keybox
                    .redact_with_options(session, &original, EMAIL)
                    .unwrap();
                let marker = keybox.get_or_create(session, kind, value).unwrap();
                assert_eq!(
                    actual,
                    template.replace("{value}", &marker),
                    "fixture line {}",
                    line_number + 1
                );
                assert_eq!(keybox.restore(session, &actual).unwrap(), original);
            }
            _ => panic!("malformed fixture line {}", line_number + 1),
        }
    }
}
