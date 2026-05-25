use serde::{Deserialize, Serialize};
use std::time::Duration;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, NfcError>;

#[derive(Debug, Error)]
pub enum NfcError {
    #[error("reader not found")]
    ReaderNotFound,
    #[error("tag not found")]
    TagNotFound,
    #[error("unsupported tag: {0}")]
    UnsupportedTag(String),
    #[error("invalid ndef payload: {0}")]
    InvalidNdef(String),
    #[error("transport error: {0}")]
    Transport(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportKind {
    Hidraw,
    Libusb,
    Pcsc,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReaderStatus {
    pub connected: bool,
    pub name: String,
    pub transport: TransportKind,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NtagKind {
    Ntag213,
    Ntag215,
    Ntag216,
    Unknown(u32),
}

impl NtagKind {
    pub fn from_vendor_type(tag_type: u32) -> Self {
        match tag_type {
            4 => Self::Ntag213,
            5 => Self::Ntag215,
            6 => Self::Ntag216,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtagInfo {
    pub kind: NtagKind,
    pub uid_hex: Option<String>,
    pub writable: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagRead {
    pub info: Option<NtagInfo>,
    pub url: Option<String>,
    pub raw_text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteOptions {
    pub initialize_ndef: bool,
    pub verify_after_write: bool,
    pub allow_experimental_writer: bool,
}

impl Default for WriteOptions {
    fn default() -> Self {
        Self {
            initialize_ndef: true,
            verify_after_write: true,
            allow_experimental_writer: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteReport {
    pub accepted_by_reader: bool,
    pub verified: bool,
    pub detail: String,
}

pub trait NfcBackend {
    fn status(&mut self) -> Result<ReaderStatus>;
    fn read_url(&mut self) -> Result<TagRead>;
    fn write_url(&mut self, url: &str, options: WriteOptions) -> Result<WriteReport>;
}

pub trait Transport {
    fn write_packet(&mut self, bytes: &[u8]) -> Result<()>;
    fn read_packet(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>>;
}
