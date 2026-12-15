use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use vuap_protocol::{PricingPolicy, ProviderPolicy, SessionAuthorization, SessionId};

use crate::error::EvidenceError;
use crate::store::{
    AgentEvidenceRecord, AgentEvidenceSnapshot, AgentEvidenceStore, GatewayEvidenceRecord,
    GatewayEvidenceSnapshot, GatewayEvidenceStore, IndependentEvidenceStore,
    ProviderEvidenceRecord, ProviderEvidenceSnapshot, ProviderEvidenceStore,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AgentSessionMetaFile {
    session_authorization: SessionAuthorization,
    pricing_policy: PricingPolicy,
    #[serde(default)]
    provider_policy: Option<ProviderPolicy>,
    #[serde(default)]
    extra_pricing_policies: Vec<PricingPolicy>,
}

/// Durable file-backed Agent evidence store using atomic metadata files and
/// append-only fsynced JSONL record logs.
pub struct FileBackedAgentStore {
    root_dir: PathBuf,
    inner: AgentEvidenceStore,
}

impl FileBackedAgentStore {
    /// Opens or initializes an Agent evidence directory, reloading any persisted sessions.
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self, EvidenceError> {
        let root_dir = root_dir.as_ref().to_path_buf();
        fs::create_dir_all(&root_dir).map_err(|e| EvidenceError::Io(e.to_string()))?;

        let mut inner = AgentEvidenceStore::new();
        for entry in fs::read_dir(&root_dir).map_err(|e| EvidenceError::Io(e.to_string()))? {
            let entry = entry.map_err(|e| EvidenceError::Io(e.to_string()))?;
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if let Some(hex_id) = name.strip_suffix(".meta.json") {
                    let meta: AgentSessionMetaFile = read_json_file(&path)?;
                    let session_id = meta.session_authorization.parameters.session_id;
                    if let Some(pp) = meta.provider_policy {
                        let policies = if meta.extra_pricing_policies.is_empty() {
                            vec![meta.pricing_policy]
                        } else {
                            meta.extra_pricing_policies
                        };
                        inner.register_multi_provider_session(
                            meta.session_authorization,
                            pp,
                            policies,
                        )?;
                    } else {
                        inner.register_session(meta.session_authorization, meta.pricing_policy);
                    }
                    let log_path = root_dir.join(format!("{hex_id}.records.jsonl"));
                    if log_path.exists() {
                        let records: Vec<AgentEvidenceRecord> = read_jsonl_records(&log_path)?;
                        for rec in records {
                            inner.record_evidence(&session_id, rec)?;
                        }
                    }
                }
            }
        }

        Ok(Self { root_dir, inner })
    }

    pub fn register_session(
        &mut self,
        session_authorization: SessionAuthorization,
        pricing_policy: PricingPolicy,
    ) -> Result<(), EvidenceError> {
        let sid = session_authorization.parameters.session_id;
        let meta = AgentSessionMetaFile {
            session_authorization: session_authorization.clone(),
            pricing_policy: pricing_policy.clone(),
            provider_policy: None,
            extra_pricing_policies: Vec::new(),
        };
        let meta_path = self.root_dir.join(format!("{}.meta.json", session_slug(&sid)));
        write_json_atomic(&meta_path, &meta)?;
        self.inner
            .register_session(session_authorization, pricing_policy);
        Ok(())
    }

    pub fn register_multi_provider_session(
        &mut self,
        session_authorization: SessionAuthorization,
        provider_policy: ProviderPolicy,
        pricing_policies: Vec<PricingPolicy>,
    ) -> Result<(), EvidenceError> {
        let first = pricing_policies.first().cloned().ok_or_else(|| {
            EvidenceError::Serialization("at least one pricing policy required".into())
        })?;
        let sid = session_authorization.parameters.session_id;
        let meta = AgentSessionMetaFile {
            session_authorization: session_authorization.clone(),
            pricing_policy: first,
            provider_policy: Some(provider_policy.clone()),
            extra_pricing_policies: pricing_policies.clone(),
        };
        let meta_path = self.root_dir.join(format!("{}.meta.json", session_slug(&sid)));
        write_json_atomic(&meta_path, &meta)?;
        self.inner.register_multi_provider_session(
            session_authorization,
            provider_policy,
            pricing_policies,
        )
    }

    pub fn record_evidence(
        &mut self,
        session_id: &SessionId,
        record: AgentEvidenceRecord,
    ) -> Result<(), EvidenceError> {
        self.inner.record_evidence(session_id, record.clone())?;
        let log_path = self
            .root_dir
            .join(format!("{}.records.jsonl", session_slug(session_id)));
        append_jsonl_record(&log_path, &record)
    }
}

impl IndependentEvidenceStore for FileBackedAgentStore {
    type Record = AgentEvidenceRecord;
    type Snapshot = AgentEvidenceSnapshot;

    fn store_name(&self) -> &'static str {
        "file_backed_agent"
    }

    fn record_count(&self, session_id: &SessionId) -> usize {
        self.inner.record_count(session_id)
    }

    fn export_snapshot(&self, session_id: &SessionId) -> Result<Self::Snapshot, EvidenceError> {
        self.inner.export_snapshot(session_id)
    }
}

/// Durable file-backed Gateway evidence store.
pub struct FileBackedGatewayStore {
    root_dir: PathBuf,
    inner: GatewayEvidenceStore,
}

impl FileBackedGatewayStore {
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self, EvidenceError> {
        let root_dir = root_dir.as_ref().to_path_buf();
        fs::create_dir_all(&root_dir).map_err(|e| EvidenceError::Io(e.to_string()))?;

        let mut inner = GatewayEvidenceStore::new();
        for entry in fs::read_dir(&root_dir).map_err(|e| EvidenceError::Io(e.to_string()))? {
            let entry = entry.map_err(|e| EvidenceError::Io(e.to_string()))?;
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if let Some(hex_id) = name.strip_suffix(".records.jsonl") {
                    let session_id = parse_session_slug(hex_id)?;
                    inner.register_session(session_id);
                    let records: Vec<GatewayEvidenceRecord> = read_jsonl_records(&path)?;
                    for rec in records {
                        inner.record_evidence(&session_id, rec)?;
                    }
                }
            }
        }
        Ok(Self { root_dir, inner })
    }

    pub fn register_session(&mut self, session_id: SessionId) {
        self.inner.register_session(session_id);
    }

    pub fn record_evidence(
        &mut self,
        session_id: &SessionId,
        record: GatewayEvidenceRecord,
    ) -> Result<(), EvidenceError> {
        self.inner.record_evidence(session_id, record.clone())?;
        let log_path = self
            .root_dir
            .join(format!("{}.records.jsonl", session_slug(session_id)));
        append_jsonl_record(&log_path, &record)
    }

    /// Simulates a catastrophic crash that wipes in-memory state.
    pub fn simulate_crash(&mut self) {
        self.inner.simulate_crash();
    }
}

impl IndependentEvidenceStore for FileBackedGatewayStore {
    type Record = GatewayEvidenceRecord;
    type Snapshot = GatewayEvidenceSnapshot;

    fn store_name(&self) -> &'static str {
        "file_backed_gateway"
    }

    fn record_count(&self, session_id: &SessionId) -> usize {
        self.inner.record_count(session_id)
    }

    fn export_snapshot(&self, session_id: &SessionId) -> Result<Self::Snapshot, EvidenceError> {
        self.inner.export_snapshot(session_id)
    }
}

/// Durable file-backed Provider evidence store.
pub struct FileBackedProviderStore {
    root_dir: PathBuf,
    inner: ProviderEvidenceStore,
}

impl FileBackedProviderStore {
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self, EvidenceError> {
        let root_dir = root_dir.as_ref().to_path_buf();
        fs::create_dir_all(&root_dir).map_err(|e| EvidenceError::Io(e.to_string()))?;

        let mut inner = ProviderEvidenceStore::new();
        for entry in fs::read_dir(&root_dir).map_err(|e| EvidenceError::Io(e.to_string()))? {
            let entry = entry.map_err(|e| EvidenceError::Io(e.to_string()))?;
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if let Some(hex_id) = name.strip_suffix(".records.jsonl") {
                    let session_id = parse_session_slug(hex_id)?;
                    inner.register_session(session_id);
                    let records: Vec<ProviderEvidenceRecord> = read_jsonl_records(&path)?;
                    for rec in records {
                        inner.record_evidence(&session_id, rec)?;
                    }
                }
            }
        }
        Ok(Self { root_dir, inner })
    }

    pub fn register_session(&mut self, session_id: SessionId) {
        self.inner.register_session(session_id);
    }

    pub fn record_evidence(
        &mut self,
        session_id: &SessionId,
        record: ProviderEvidenceRecord,
    ) -> Result<(), EvidenceError> {
        self.inner.record_evidence(session_id, record.clone())?;
        let log_path = self
            .root_dir
            .join(format!("{}.records.jsonl", session_slug(session_id)));
        append_jsonl_record(&log_path, &record)
    }
}

impl IndependentEvidenceStore for FileBackedProviderStore {
    type Record = ProviderEvidenceRecord;
    type Snapshot = ProviderEvidenceSnapshot;

    fn store_name(&self) -> &'static str {
        "file_backed_provider"
    }

    fn record_count(&self, session_id: &SessionId) -> usize {
        self.inner.record_count(session_id)
    }

    fn export_snapshot(&self, session_id: &SessionId) -> Result<Self::Snapshot, EvidenceError> {
        self.inner.export_snapshot(session_id)
    }
}

fn session_slug(session_id: &SessionId) -> String {
    let hex_str = session_id.0.to_hex();
    hex_str.strip_prefix("0x").unwrap_or(&hex_str).to_string()
}

fn parse_session_slug(slug: &str) -> Result<SessionId, EvidenceError> {
    vuap_protocol::Digest256::from_hex(slug)
        .map(SessionId)
        .map_err(|e| EvidenceError::Serialization(e.to_string()))
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), EvidenceError> {
    let tmp_path = path.with_extension("tmp");
    let json = serde_json::to_string_pretty(value)
        .map_err(|e| EvidenceError::Serialization(e.to_string()))?;
    {
        let mut f = File::create(&tmp_path).map_err(|e| EvidenceError::Io(e.to_string()))?;
        f.write_all(json.as_bytes())
            .map_err(|e| EvidenceError::Io(e.to_string()))?;
        f.sync_all().map_err(|e| EvidenceError::Io(e.to_string()))?;
    }
    fs::rename(&tmp_path, path).map_err(|e| EvidenceError::Io(e.to_string()))
}

fn read_json_file<T: DeserializeOwned>(path: &Path) -> Result<T, EvidenceError> {
    let contents = fs::read_to_string(path).map_err(|e| EvidenceError::Io(e.to_string()))?;
    serde_json::from_str(&contents).map_err(|e| EvidenceError::Serialization(e.to_string()))
}

fn append_jsonl_record<T: Serialize>(path: &Path, record: &T) -> Result<(), EvidenceError> {
    let line =
        serde_json::to_string(record).map_err(|e| EvidenceError::Serialization(e.to_string()))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| EvidenceError::Io(e.to_string()))?;
    writeln!(file, "{line}").map_err(|e| EvidenceError::Io(e.to_string()))?;
    file.sync_data()
        .map_err(|e| EvidenceError::Io(e.to_string()))
}

fn read_jsonl_records<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>, EvidenceError> {
    let file = File::open(path).map_err(|e| EvidenceError::Io(e.to_string()))?;
    let reader = BufReader::new(file);
    let raw_lines: Vec<String> = reader
        .lines()
        .collect::<Result<_, _>>()
        .map_err(|e| EvidenceError::Io(e.to_string()))?;

    let mut out = Vec::new();
    let total = raw_lines.len();
    for (idx, line) in raw_lines.into_iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<T>(trimmed) {
            Ok(rec) => out.push(rec),
            Err(e) if idx + 1 == total => {
                // Ignore incomplete trailing record caused by an abrupt crash mid-write
                eprintln!(
                    "WARN: ignoring truncated trailing JSONL record in {}: {}",
                    path.display(),
                    e
                );
            }
            Err(e) => return Err(EvidenceError::Serialization(e.to_string())),
        }
    }
    Ok(out)
}