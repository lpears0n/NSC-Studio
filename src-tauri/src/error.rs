use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
#[allow(dead_code)]
pub enum AppError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Unsupported format: {0}")]
    UnsupportedFormat(String),

    #[error("Malformed file: {0}")]
    Malformed(String),

    #[error("Missing key: {0}")]
    MissingKey(String),

    #[error("Keys not loaded")]
    KeysNotLoaded,

    #[error("{0}")]
    Other(String),
}

impl AppError {
    #[allow(dead_code)]
    pub fn msg(s: impl Into<String>) -> Self {
        AppError::Other(s.into())
    }
}

impl From<anyhow::Error> for AppError {
    fn from(e: anyhow::Error) -> Self {
        AppError::Other(e.to_string())
    }
}

impl Serialize for AppError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

pub type AppResult<T> = Result<T, AppError>;
