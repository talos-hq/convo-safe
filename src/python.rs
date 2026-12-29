use crate::{Error, Keybox, RedactionOptions, SessionId, redact_json_one_way, redact_one_way};
use pyo3::{
    exceptions::{PyRuntimeError, PyValueError},
    prelude::*,
};
use std::path::PathBuf;
use zeroize::Zeroizing;

fn extract_secret_type(kind: &Bound<'_, PyAny>) -> PyResult<crate::SecretType> {
    if let Ok(raw) = kind.extract::<String>() {
        return raw.parse().map_err(python_error);
    }
    let enum_cls = kind.py().import("enum")?.getattr("Enum")?;
    if kind.is_instance(&enum_cls)? {
        let raw: String = kind.getattr("value")?.extract()?;
        return raw.parse().map_err(python_error);
    }
    Err(python_error(Error::InvalidType))
}

fn python_error(error: Error) -> PyErr {
    match error {
        Error::InvalidKey
        | Error::InvalidType
        | Error::InvalidSecret
        | Error::UnknownSession
        | Error::InvalidJson => PyValueError::new_err(error.to_string()),
        _ => PyRuntimeError::new_err(error.to_string()),
    }
}

#[pyfunction]
#[pyo3(name = "redact_one_way", signature = (text, *, redact_email = false, redact_long_ids = false))]
fn py_redact_one_way(text: &str, redact_email: bool, redact_long_ids: bool) -> String {
    redact_one_way(
        text,
        RedactionOptions {
            redact_email,
            redact_long_ids,
        },
    )
}

#[pyfunction]
#[pyo3(name = "redact_json_one_way", signature = (text, *, redact_email = false, redact_long_ids = false))]
fn py_redact_json_one_way(
    text: &str,
    redact_email: bool,
    redact_long_ids: bool,
) -> PyResult<String> {
    redact_json_one_way(
        text,
        RedactionOptions {
            redact_email,
            redact_long_ids,
        },
    )
    .map_err(python_error)
}

#[pyclass(unsendable, name = "Keybox", module = "convo_safe")]
struct PythonKeybox(Keybox);

#[pymethods]
impl PythonKeybox {
    #[new]
    fn open(path: PathBuf, master_key: &[u8]) -> PyResult<Self> {
        let key = Zeroizing::new(
            <[u8; 32]>::try_from(master_key).map_err(|_| python_error(Error::InvalidKey))?,
        );
        Keybox::open(path, &key).map(Self).map_err(python_error)
    }

    #[staticmethod]
    fn open_replay(session_log: PathBuf, master_key: &[u8]) -> PyResult<Self> {
        let key = Zeroizing::new(
            <[u8; 32]>::try_from(master_key).map_err(|_| python_error(Error::InvalidKey))?,
        );
        Keybox::open_replay(session_log, &key)
            .map(Self)
            .map_err(python_error)
    }

    #[staticmethod]
    fn resume_replay(session_log: PathBuf, master_key: &[u8]) -> PyResult<Self> {
        let key = Zeroizing::new(
            <[u8; 32]>::try_from(master_key).map_err(|_| python_error(Error::InvalidKey))?,
        );
        Keybox::resume_replay(session_log, &key)
            .map(Self)
            .map_err(python_error)
    }

    #[getter]
    fn replay_session(&self) -> Option<SessionId> {
        self.0.replay_session()
    }

    #[getter]
    fn replay_identity(&self) -> Option<String> {
        self.0.replay_identity()
    }

    #[getter]
    fn replay_sidecar_id(&self) -> Option<String> {
        self.0.replay_sidecar_id()
    }

    fn fork_replay(&self, new_log: PathBuf) -> PyResult<()> {
        self.0.fork_replay(new_log).map_err(python_error)
    }

    fn seal_replay(&mut self) -> PyResult<()> {
        self.0.seal_replay().map_err(python_error)
    }

    fn checkpoint(&self, session: SessionId, session_log: PathBuf) -> PyResult<()> {
        self.0
            .checkpoint(session, session_log)
            .map_err(python_error)
    }

    fn finalize_replay(&self, session: SessionId, session_log: PathBuf) -> PyResult<()> {
        self.0
            .finalize_replay(session, session_log)
            .map_err(python_error)
    }

    fn create_session(&mut self) -> PyResult<SessionId> {
        self.0.create_session().map_err(python_error)
    }

    fn get_or_create(
        &mut self,
        session: SessionId,
        kind: &Bound<'_, PyAny>,
        secret: &str,
    ) -> PyResult<String> {
        self.0
            .get_or_create(session, extract_secret_type(kind)?, secret)
            .map_err(python_error)
    }

    #[pyo3(signature = (session, text, *, redact_email = false, redact_long_ids = false))]
    fn redact(
        &mut self,
        session: SessionId,
        text: &str,
        redact_email: bool,
        redact_long_ids: bool,
    ) -> PyResult<String> {
        self.0
            .redact_with_options(
                session,
                text,
                RedactionOptions {
                    redact_email,
                    redact_long_ids,
                },
            )
            .map_err(python_error)
    }

    #[pyo3(signature = (session, text, *, redact_email = false, redact_long_ids = false))]
    fn redact_model_text(
        &mut self,
        session: SessionId,
        text: &str,
        redact_email: bool,
        redact_long_ids: bool,
    ) -> PyResult<String> {
        self.0
            .redact_model_text(
                session,
                text,
                RedactionOptions {
                    redact_email,
                    redact_long_ids,
                },
            )
            .map_err(python_error)
    }

    #[pyo3(signature = (session, text, *, redact_email = false, redact_long_ids = false))]
    fn redact_json(
        &mut self,
        session: SessionId,
        text: &str,
        redact_email: bool,
        redact_long_ids: bool,
    ) -> PyResult<String> {
        self.0
            .redact_json(
                session,
                text,
                RedactionOptions {
                    redact_email,
                    redact_long_ids,
                },
            )
            .map_err(python_error)
    }

    fn validate_references(&self, session: SessionId, text: &str) -> PyResult<()> {
        self.0
            .validate_references(session, text)
            .map_err(python_error)
    }

    fn restore_strict(&self, session: SessionId, text: &str, max_bytes: usize) -> PyResult<String> {
        self.0
            .restore_strict(session, text, max_bytes)
            .map_err(python_error)
    }

    fn restore(&self, session: SessionId, text: &str) -> PyResult<String> {
        self.0.restore(session, text).map_err(python_error)
    }
}

#[pymodule]
fn _native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<PythonKeybox>()?;
    module.add_function(wrap_pyfunction!(py_redact_one_way, module)?)?;
    module.add_function(wrap_pyfunction!(py_redact_json_one_way, module)?)?;
    Ok(())
}
