//! Report assembly, JSON serialization (schema v1.0), terminal renderer, diff engine,
//! and self-contained interactive HTML compatibility matrix generator.

pub mod diff;
pub mod html;
pub mod terminal;

use crate::fingerprint::EnvFingerprint;
use crate::json::JsonValue;
use crate::probes::ProbeResult;
use crate::profiles::{ProfileEvaluation, RemediationHint};
use crate::transport::PeerInfo;

pub const SCHEMA_VERSION: &str = "1.0";
pub const LOCKGAUGE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug)]
pub struct FullReport {
    pub schema_version: String,
    pub tool_version: String,
    pub mode: String,
    pub transport: String,
    pub duration_ms: u64,
    pub av_interferer_hits: u64,
    pub environment: EnvFingerprint,
    pub peer: PeerInfo,
    pub probes: Vec<ProbeResult>,
    pub profiles: Vec<ProfileEvaluation>,
    pub remediations: Vec<RemediationHint>,
}

impl FullReport {
    pub fn to_json(&self) -> JsonValue {
        let peer_json = JsonValue::obj(vec![
            ("os", JsonValue::str_val(&self.peer.os)),
            ("arch", JsonValue::str_val(&self.peer.arch)),
            (
                "apis",
                JsonValue::Array(
                    self.peer
                        .apis
                        .iter()
                        .map(|a| JsonValue::str_val(a.as_str()))
                        .collect(),
                ),
            ),
        ]);

        JsonValue::obj(vec![
            ("schema_version", JsonValue::str_val(&self.schema_version)),
            ("tool_version", JsonValue::str_val(&self.tool_version)),
            ("mode", JsonValue::str_val(&self.mode)),
            ("transport", JsonValue::str_val(&self.transport)),
            ("duration_ms", JsonValue::Int(self.duration_ms as i64)),
            ("av_interferer_hits", JsonValue::Int(self.av_interferer_hits as i64)),
            ("environment", self.environment.to_json()),
            ("peer", peer_json),
            (
                "probes",
                JsonValue::Array(self.probes.iter().map(ProbeResult::to_json).collect()),
            ),
            (
                "profiles",
                JsonValue::Array(self.profiles.iter().map(ProfileEvaluation::to_json).collect()),
            ),
            (
                "remediations",
                JsonValue::Array(self.remediations.iter().map(RemediationHint::to_json).collect()),
            ),
        ])
    }
}
