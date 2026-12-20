#![forbid(unsafe_code)]
//! Public metadata only. No raw key material is returned by admin endpoints.
use serde::{Deserialize, Serialize};
pub const MAX_RESPONSE: usize = 256 * 1024;
pub const MAX_VERSIONS: i64 = 256;
pub const MAX_OBJECTS: i64 = 10_000;
pub const MAX_EVENTS: i64 = 100_000;
pub const MAX_BACKUP_BYTES: u64 = 64 * 1024 * 1024;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Operator,
    Auditor,
}
impl Role {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "operator" => Some(Self::Operator),
            "auditor" => Some(Self::Auditor),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Auditor => "auditor",
        }
    }
}
#[derive(Debug, Serialize, Deserialize)]
pub struct VersionInfo {
    pub version: i64,
    pub active: bool,
    pub created: i64,
    pub objects: i64,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct RootProtection {
    pub provider: String,
    pub fingerprint: Option<String>,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Status {
    pub server_id: String,
    pub role: Role,
    pub active_version: i64,
    pub objects: i64,
    pub versions: Vec<VersionInfo>,
    #[serde(default)]
    pub root_protection: Option<RootProtection>,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Rotation {
    pub previous_version: i64,
    pub active_version: i64,
    pub rewrapped: i64,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Event {
    pub sequence: i64,
    pub at: i64,
    pub actor: String,
    pub operation: String,
    pub detail: String,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct AuditReport {
    pub integrity_verified: bool,
    pub total: i64,
    pub recent: Vec<Event>,
}
