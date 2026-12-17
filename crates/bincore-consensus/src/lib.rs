//! BinCore 服务器集群的 Raft 共识核心。
//!
//! 本 crate 只实现可确定性测试的 Raft 状态机、持久状态接口与稳定的消息编码，
//! 不负责网络收发、成员发现或把日志命令应用到注册表；这些由 `bincore-server`
//! 集成层完成。

use std::collections::{BTreeSet, HashMap};
use std::convert::Infallible;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use thiserror::Error;

pub type Term = u64;
pub type LogIndex = u64;

pub const RAFT_WIRE_MAGIC: [u8; 4] = *b"BCRF";
pub const RAFT_WIRE_VERSION: u8 = 1;
pub const MAX_RAFT_ENTRIES_PER_MESSAGE: usize = 256;
pub const MAX_RAFT_COMMAND_LEN: usize = 1024 * 1024;
pub const MAX_RAFT_MEMBERS: usize = 64;
const PERSISTENT_MAGIC: [u8; 8] = *b"BCRAST01";
const PERSISTENT_CHECKSUM_LEN: usize = 32;
const MAX_PERSISTED_STATE_BYTES: usize = 64 * 1024 * 1024;
const MAX_PERSISTED_LOG_ENTRIES: usize = 1_000_000;

const DEFAULT_ELECTION_TIMEOUT_MIN: u64 = 1_500;
const DEFAULT_ELECTION_TIMEOUT_MAX: u64 = 3_000;
const DEFAULT_HEARTBEAT_INTERVAL: u64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServerId(pub [u8; 16]);

impl ServerId {
    pub fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for ServerId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Follower,
    Candidate,
    Leader,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Follower => "follower",
            Self::Candidate => "candidate",
            Self::Leader => "leader",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ConsensusConfig {
    pub id: ServerId,
    pub members: Vec<ServerId>,
    pub election_timeout_min: u64,
    pub election_timeout_max: u64,
    pub heartbeat_interval: u64,
    pub seed: u64,
}

impl ConsensusConfig {
    pub fn new(id: ServerId, members: Vec<ServerId>) -> Self {
        Self {
            id,
            members,
            election_timeout_min: DEFAULT_ELECTION_TIMEOUT_MIN,
            election_timeout_max: DEFAULT_ELECTION_TIMEOUT_MAX,
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            seed: 0x243f_6a88_85a3_08d3,
        }
    }

    fn normalized_members(&self) -> Result<BTreeSet<ServerId>, ConsensusError> {
        if self.members.is_empty() {
            return Err(ConsensusError::InvalidConfig(
                "at least one consensus member is required",
            ));
        }
        let members: BTreeSet<ServerId> =
            self.members.iter().copied().collect();
        if members.len() != self.members.len() {
            return Err(ConsensusError::InvalidConfig(
                "consensus members must be unique",
            ));
        }
        if !members.contains(&self.id) {
            return Err(ConsensusError::InvalidConfig(
                "the local server must be a consensus member",
            ));
        }
        if self.election_timeout_min == 0
            || self.election_timeout_max < self.election_timeout_min
        {
            return Err(ConsensusError::InvalidConfig(
                "invalid election timeout range",
            ));
        }
        if self.heartbeat_interval == 0
            || self.heartbeat_interval >= self.election_timeout_min
        {
            return Err(ConsensusError::InvalidConfig(
                "heartbeat interval must be greater than zero and below the election timeout",
            ));
        }
        Ok(members)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryPayload {
    Noop,
    Command(Vec<u8>),
    Config {
        members: Vec<ServerId>,
        joint: bool,
    },
}

fn validate_member_list(members: &[ServerId]) -> Result<(), ConsensusError> {
    if members.is_empty() || members.len() > MAX_RAFT_MEMBERS {
        return Err(ConsensusError::InvalidState);
    }
    let unique: BTreeSet<ServerId> = members.iter().copied().collect();
    if unique.len() != members.len() {
        return Err(ConsensusError::InvalidState);
    }
    Ok(())
}

fn encode_entry_payload(out: &mut Vec<u8>, payload: &EntryPayload) {
    match payload {
        EntryPayload::Noop => out.push(0),
        EntryPayload::Command(command) => {
            out.push(1);
            let length = u32::try_from(command.len())
                .expect("raft command length fits in u32");
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(command);
        }
        EntryPayload::Config { members, joint } => {
            out.push(2);
            out.push(u8::from(*joint));
            let count = u16::try_from(members.len())
                .expect("raft member count fits in u16");
            out.extend_from_slice(&count.to_be_bytes());
            for member in members {
                out.extend_from_slice(member.as_bytes());
            }
        }
    }
}

fn decode_entry_payload(
    input: &mut Reader<'_>,
) -> Result<EntryPayload, ConsensusError> {
    match input.u8()? {
        0 => Ok(EntryPayload::Noop),
        1 => {
            let length = input.u32()? as usize;
            if length > MAX_RAFT_COMMAND_LEN {
                return Err(ConsensusError::InvalidMessage(
                    "consensus command is too large",
                ));
            }
            Ok(EntryPayload::Command(input.bytes(length)?.to_vec()))
        }
        2 => {
            let joint = input.bool()?;
            let count = usize::from(input.u16()?);
            if count == 0 || count > MAX_RAFT_MEMBERS {
                return Err(ConsensusError::InvalidMessage(
                    "invalid consensus member count",
                ));
            }
            let mut members = Vec::with_capacity(count);
            for _ in 0..count {
                members.push(input.server_id()?);
            }
            if validate_member_list(&members).is_err() {
                return Err(ConsensusError::InvalidMessage(
                    "consensus member list is invalid",
                ));
            }
            Ok(EntryPayload::Config { members, joint })
        }
        _ => Err(ConsensusError::InvalidMessage(
            "unknown log entry payload kind",
        )),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub index: LogIndex,
    pub term: Term,
    pub payload: EntryPayload,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersistentState {
    pub current_term: Term,
    pub voted_for: Option<ServerId>,
    pub log: Vec<LogEntry>,
}

impl PersistentState {
    fn validate(&self) -> Result<(), ConsensusError> {
        for (offset, entry) in self.log.iter().enumerate() {
            let expected_index = (offset as u64)
                .checked_add(1)
                .ok_or(ConsensusError::InvalidState)?;
            if entry.index != expected_index || entry.term == 0 {
                return Err(ConsensusError::InvalidState);
            }
            match &entry.payload {
                EntryPayload::Noop => {}
                EntryPayload::Command(command) => {
                    if command.len() > MAX_RAFT_COMMAND_LEN {
                        return Err(ConsensusError::InvalidState);
                    }
                }
                EntryPayload::Config { members, .. } => {
                    validate_member_list(members)?;
                }
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, ConsensusError> {
        self.validate()?;
        let mut out = Vec::new();
        out.extend_from_slice(&PERSISTENT_MAGIC);
        out.extend_from_slice(&self.current_term.to_be_bytes());
        match self.voted_for {
            Some(id) => {
                out.push(1);
                out.extend_from_slice(id.as_bytes());
            }
            None => out.push(0),
        }
        let count = u32::try_from(self.log.len())
            .map_err(|_| ConsensusError::InvalidState)?;
        out.extend_from_slice(&count.to_be_bytes());
        for entry in &self.log {
            out.extend_from_slice(&entry.index.to_be_bytes());
            out.extend_from_slice(&entry.term.to_be_bytes());
            encode_entry_payload(&mut out, &entry.payload);
            if out.len() + PERSISTENT_CHECKSUM_LEN
                > MAX_PERSISTED_STATE_BYTES
            {
                return Err(ConsensusError::InvalidState);
            }
        }
        let checksum = blake3::hash(&out);
        out.extend_from_slice(checksum.as_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ConsensusError> {
        if bytes.len() < PERSISTENT_MAGIC.len() + 8 + 1 + 4
            + PERSISTENT_CHECKSUM_LEN
            || bytes.len() > MAX_PERSISTED_STATE_BYTES
        {
            return Err(ConsensusError::InvalidState);
        }
        let (payload, checksum) =
            bytes.split_at(bytes.len() - PERSISTENT_CHECKSUM_LEN);
        if blake3::hash(payload).as_bytes() != checksum {
            return Err(ConsensusError::InvalidState);
        }
        let mut input = Reader::new(payload);
        if input.bytes(PERSISTENT_MAGIC.len())? != PERSISTENT_MAGIC {
            return Err(ConsensusError::InvalidState);
        }
        let current_term = input.u64()?;
        let voted_for = match input.u8()? {
            0 => None,
            1 => Some(input.server_id()?),
            _ => return Err(ConsensusError::InvalidState),
        };
        let count = input.u32()? as usize;
        if count > MAX_PERSISTED_LOG_ENTRIES {
            return Err(ConsensusError::InvalidState);
        }
        let mut log = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let index = input.u64()?;
            let term = input.u64()?;
            let payload = decode_entry_payload(&mut input)
                .map_err(|_| ConsensusError::InvalidState)?;
            log.push(LogEntry { index, term, payload });
        }
        if !input.is_empty() {
            return Err(ConsensusError::InvalidState);
        }
        let state = Self {
            current_term,
            voted_for,
            log,
        };
        state.validate()?;
        Ok(state)
    }
}

pub trait RaftStorage {
    type Error: fmt::Display;

    fn load(&mut self) -> Result<PersistentState, Self::Error>;
    fn save(&mut self, state: &PersistentState) -> Result<(), Self::Error>;
}

#[derive(Clone, Default)]
pub struct MemoryStorage {
    state: Arc<Mutex<PersistentState>>,
    saves: Arc<AtomicU64>,
}

impl MemoryStorage {
    pub fn new(initial: PersistentState) -> Self {
        Self {
            state: Arc::new(Mutex::new(initial)),
            saves: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn snapshot(&self) -> PersistentState {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn saves(&self) -> u64 {
        self.saves.load(Ordering::Relaxed)
    }
}

impl RaftStorage for MemoryStorage {
    type Error = Infallible;

    fn load(&mut self) -> Result<PersistentState, Self::Error> {
        Ok(self.snapshot())
    }

    fn save(&mut self, state: &PersistentState) -> Result<(), Self::Error> {
        *self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            state.clone();
        self.saves.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum FileRaftStorageError {
    #[error("cannot {action} raft state file {path}: {source}")]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid raft state file {path}: {reason}")]
    Invalid { path: PathBuf, reason: String },
}

#[derive(Clone, Debug)]
pub struct FileRaftStorage {
    path: PathBuf,
}

impl FileRaftStorage {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl RaftStorage for FileRaftStorage {
    type Error = FileRaftStorageError;

    fn load(&mut self) -> Result<PersistentState, Self::Error> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(PersistentState::default())
            }
            Err(source) => {
                return Err(FileRaftStorageError::Io {
                    action: "open",
                    path: self.path.clone(),
                    source,
                })
            }
        };
        let mut bytes = Vec::new();
        file.take((MAX_PERSISTED_STATE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|source| FileRaftStorageError::Io {
                action: "read",
                path: self.path.clone(),
                source,
            })?;
        if bytes.len() > MAX_PERSISTED_STATE_BYTES {
            return Err(FileRaftStorageError::Invalid {
                path: self.path.clone(),
                reason: "file exceeds the size limit".to_string(),
            });
        }
        PersistentState::decode(&bytes).map_err(|error| {
            FileRaftStorageError::Invalid {
                path: self.path.clone(),
                reason: error.to_string(),
            }
        })
    }

    fn save(
        &mut self,
        state: &PersistentState,
    ) -> Result<(), Self::Error> {
        let bytes = state.encode().map_err(|error| {
            FileRaftStorageError::Invalid {
                path: self.path.clone(),
                reason: error.to_string(),
            }
        })?;
        write_atomic(&self.path, &bytes)
    }
}

fn write_atomic(
    path: &Path,
    bytes: &[u8],
) -> Result<(), FileRaftStorageError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or_else(|| FileRaftStorageError::Invalid {
            path: path.to_path_buf(),
            reason: "state path has no file name".to_string(),
        })?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let temp_path = parent.join(format!(
        ".{file_name}.tmp-{}-{nonce:032x}",
        std::process::id()
    ));
    let result = (|| -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp_path, path)?;
        #[cfg(unix)]
        {
            File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    if let Err(source) = result {
        let _ = fs::remove_file(&temp_path);
        return Err(FileRaftStorageError::Io {
            action: "write",
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConsensusError {
    #[error("invalid consensus configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("invalid persisted consensus state")]
    InvalidState,
    #[error("consensus storage error: {0}")]
    Storage(String),
    #[error("message sender is not a consensus member")]
    UnknownMember,
    #[error("message sender does not match its declared identity")]
    SenderMismatch,
    #[error("invalid consensus message: {0}")]
    InvalidMessage(&'static str),
    #[error("proposal rejected because this node is not the leader")]
    NotLeader,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestVote {
    pub term: Term,
    pub candidate_id: ServerId,
    pub last_log_index: LogIndex,
    pub last_log_term: Term,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestVoteResponse {
    pub term: Term,
    pub voter_id: ServerId,
    pub vote_granted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppendEntries {
    pub term: Term,
    pub leader_id: ServerId,
    pub prev_log_index: LogIndex,
    pub prev_log_term: Term,
    pub leader_commit: LogIndex,
    pub entries: Vec<LogEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppendEntriesResponse {
    pub term: Term,
    pub responder_id: ServerId,
    pub success: bool,
    pub match_index: LogIndex,
    pub conflict_index: LogIndex,
    pub conflict_term: Term,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RaftMessage {
    RequestVote(RequestVote),
    RequestVoteResponse(RequestVoteResponse),
    AppendEntries(AppendEntries),
    AppendEntriesResponse(AppendEntriesResponse),
}

impl RaftMessage {
    pub fn term(&self) -> Term {
        match self {
            Self::RequestVote(message) => message.term,
            Self::RequestVoteResponse(message) => message.term,
            Self::AppendEntries(message) => message.term,
            Self::AppendEntriesResponse(message) => message.term,
        }
    }

    pub fn sender_id(&self) -> ServerId {
        match self {
            Self::RequestVote(message) => message.candidate_id,
            Self::RequestVoteResponse(message) => message.voter_id,
            Self::AppendEntries(message) => message.leader_id,
            Self::AppendEntriesResponse(message) => message.responder_id,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&RAFT_WIRE_MAGIC);
        out.push(RAFT_WIRE_VERSION);
        match self {
            Self::RequestVote(message) => {
                out.push(1);
                out.extend_from_slice(&message.term.to_be_bytes());
                out.extend_from_slice(message.candidate_id.as_bytes());
                out.extend_from_slice(
                    &message.last_log_index.to_be_bytes(),
                );
                out.extend_from_slice(&message.last_log_term.to_be_bytes());
            }
            Self::RequestVoteResponse(message) => {
                out.push(2);
                out.extend_from_slice(&message.term.to_be_bytes());
                out.extend_from_slice(message.voter_id.as_bytes());
                out.push(u8::from(message.vote_granted));
            }
            Self::AppendEntries(message) => {
                out.push(3);
                out.extend_from_slice(&message.term.to_be_bytes());
                out.extend_from_slice(message.leader_id.as_bytes());
                out.extend_from_slice(
                    &message.prev_log_index.to_be_bytes(),
                );
                out.extend_from_slice(
                    &message.prev_log_term.to_be_bytes(),
                );
                out.extend_from_slice(
                    &message.leader_commit.to_be_bytes(),
                );
                out.extend_from_slice(
                    &(message.entries.len() as u16).to_be_bytes(),
                );
                for entry in &message.entries {
                    out.extend_from_slice(&entry.index.to_be_bytes());
                    out.extend_from_slice(&entry.term.to_be_bytes());
                    encode_entry_payload(&mut out, &entry.payload);
                }
            }
            Self::AppendEntriesResponse(message) => {
                out.push(4);
                out.extend_from_slice(&message.term.to_be_bytes());
                out.extend_from_slice(message.responder_id.as_bytes());
                out.push(u8::from(message.success));
                out.extend_from_slice(
                    &message.match_index.to_be_bytes(),
                );
                out.extend_from_slice(
                    &message.conflict_index.to_be_bytes(),
                );
                out.extend_from_slice(
                    &message.conflict_term.to_be_bytes(),
                );
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ConsensusError> {
        if bytes.len() < 5 {
            return Err(ConsensusError::InvalidMessage(
                "message is too short",
            ));
        }
        if bytes[..4] != RAFT_WIRE_MAGIC {
            return Err(ConsensusError::InvalidMessage(
                "bad message magic",
            ));
        }
        if bytes[4] != RAFT_WIRE_VERSION {
            return Err(ConsensusError::InvalidMessage(
                "unsupported message version",
            ));
        }
        let mut input = Reader::new(&bytes[5..]);
        let message = match input.u8()? {
            1 => Self::RequestVote(RequestVote {
                term: input.u64()?,
                candidate_id: input.server_id()?,
                last_log_index: input.u64()?,
                last_log_term: input.u64()?,
            }),
            2 => {
                let term = input.u64()?;
                let voter_id = input.server_id()?;
                let vote_granted = input.bool()?;
                Self::RequestVoteResponse(RequestVoteResponse {
                    term,
                    voter_id,
                    vote_granted,
                })
            }
            3 => {
                let term = input.u64()?;
                let leader_id = input.server_id()?;
                let prev_log_index = input.u64()?;
                let prev_log_term = input.u64()?;
                let leader_commit = input.u64()?;
                let count = usize::from(input.u16()?);
                if count > MAX_RAFT_ENTRIES_PER_MESSAGE {
                    return Err(ConsensusError::InvalidMessage(
                        "too many log entries in one message",
                    ));
                }
                let mut entries = Vec::with_capacity(count);
                for offset in 0..count {
                    let index = input.u64()?;
                    let entry_term = input.u64()?;
                    let payload = decode_entry_payload(&mut input)?;
                    let expected_index = prev_log_index
                        .checked_add(1)
                        .and_then(|first| first.checked_add(offset as u64))
                        .ok_or(ConsensusError::InvalidMessage(
                            "log entry index overflow",
                        ))?;
                    if index != expected_index || entry_term == 0 {
                        return Err(ConsensusError::InvalidMessage(
                            "invalid log entry index or term",
                        ));
                    }
                    entries.push(LogEntry {
                        index,
                        term: entry_term,
                        payload,
                    });
                }
                if prev_log_index == 0 && prev_log_term != 0 {
                    return Err(ConsensusError::InvalidMessage(
                        "prev_log_term must be zero when prev_log_index is zero",
                    ));
                }
                Self::AppendEntries(AppendEntries {
                    term,
                    leader_id,
                    prev_log_index,
                    prev_log_term,
                    leader_commit,
                    entries,
                })
            }
            4 => {
                let term = input.u64()?;
                let responder_id = input.server_id()?;
                let success = input.bool()?;
                let match_index = input.u64()?;
                let conflict_index = input.u64()?;
                let conflict_term = input.u64()?;
                Self::AppendEntriesResponse(AppendEntriesResponse {
                    term,
                    responder_id,
                    success,
                    match_index,
                    conflict_index,
                    conflict_term,
                })
            }
            _ => {
                return Err(ConsensusError::InvalidMessage(
                    "unknown message kind",
                ))
            }
        };
        if !input.is_empty() {
            return Err(ConsensusError::InvalidMessage(
                "trailing bytes after message",
            ));
        }
        Ok(message)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RaftAction {
    Send {
        to: ServerId,
        message: RaftMessage,
    },
    Applied {
        index: LogIndex,
        term: Term,
        payload: EntryPayload,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsensusSnapshot {
    pub id: ServerId,
    pub term: Term,
    pub role: Role,
    pub leader_id: Option<ServerId>,
    pub commit_index: LogIndex,
    pub last_applied: LogIndex,
    pub last_log_index: LogIndex,
}

pub struct RaftNode<S: RaftStorage> {
    id: ServerId,
    base_members: BTreeSet<ServerId>,
    members: BTreeSet<ServerId>,
    joint_members: Option<BTreeSet<ServerId>>,
    joint_config_index: Option<LogIndex>,
    heartbeat_interval: u64,
    election_timeout_min: u64,
    election_timeout_max: u64,
    rng_state: u64,
    storage: S,
    state: PersistentState,
    role: Role,
    leader_id: Option<ServerId>,
    commit_index: LogIndex,
    last_applied: LogIndex,
    election_deadline: Option<u64>,
    heartbeat_deadline: u64,
    votes: BTreeSet<ServerId>,
    next_index: HashMap<ServerId, LogIndex>,
    match_index: HashMap<ServerId, LogIndex>,
}

impl<S: RaftStorage> RaftNode<S> {
    pub fn new(
        config: ConsensusConfig,
        mut storage: S,
    ) -> Result<Self, ConsensusError> {
        let members = config.normalized_members()?;
        let state = storage
            .load()
            .map_err(|error| ConsensusError::Storage(error.to_string()))?;
        state.validate()?;
        let mut seed = config.seed ^ id_seed(&config.id);
        if seed == 0 {
            seed = 0x9e37_79b9_7f4a_7c15;
        }
        let mut node = Self {
            id: config.id,
            base_members: members.clone(),
            members,
            joint_members: None,
            joint_config_index: None,
            heartbeat_interval: config.heartbeat_interval,
            election_timeout_min: config.election_timeout_min,
            election_timeout_max: config.election_timeout_max,
            rng_state: seed,
            storage,
            state,
            role: Role::Follower,
            leader_id: None,
            commit_index: 0,
            last_applied: 0,
            election_deadline: None,
            heartbeat_deadline: 0,
            votes: BTreeSet::new(),
            next_index: HashMap::new(),
            match_index: HashMap::new(),
        };
        node.recompute_membership();
        Ok(node)
    }

    pub fn id(&self) -> ServerId {
        self.id
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn leader_id(&self) -> Option<ServerId> {
        self.leader_id
    }

    pub fn term(&self) -> Term {
        self.state.current_term
    }

    pub fn commit_index(&self) -> LogIndex {
        self.commit_index
    }

    pub fn last_applied(&self) -> LogIndex {
        self.last_applied
    }

    pub fn last_log_index(&self) -> LogIndex {
        self.state.log.len() as LogIndex
    }

    pub fn members(&self) -> Vec<ServerId> {
        self.members.iter().copied().collect()
    }

    pub fn is_member(&self, id: ServerId) -> bool {
        self.voting_members().contains(&id)
    }

    pub fn membership_change_in_progress(&self) -> bool {
        self.joint_members.is_some()
    }

    fn voting_members(&self) -> BTreeSet<ServerId> {
        let mut members = self.members.clone();
        if let Some(joint) = &self.joint_members {
            members.extend(joint.iter().copied());
        }
        members
    }

    fn has_quorum<F>(&self, pred: F) -> bool
    where
        F: Fn(&ServerId) -> bool,
    {
        fn majority<F: Fn(&ServerId) -> bool>(
            members: &BTreeSet<ServerId>,
            pred: &F,
        ) -> bool {
            let votes = members.iter().filter(|id| pred(id)).count();
            votes > members.len() / 2
        }
        majority(&self.members, &pred)
            && self
                .joint_members
                .as_ref()
                .is_none_or(|joint| majority(joint, &pred))
    }

    fn recompute_membership(&mut self) {
        let mut members = self.base_members.clone();
        let mut joint_members = None;
        let mut joint_config_index = None;
        for entry in &self.state.log {
            if let EntryPayload::Config {
                members: configured,
                joint,
            } = &entry.payload
            {
                let configured: BTreeSet<ServerId> =
                    configured.iter().copied().collect();
                if *joint {
                    joint_members = Some(configured);
                    joint_config_index = Some(entry.index);
                } else {
                    members = configured;
                    joint_members = None;
                    joint_config_index = None;
                }
            }
        }
        self.members = members;
        self.joint_members = joint_members;
        self.joint_config_index = joint_config_index;
        if self.role == Role::Leader {
            self.sync_replication_tracking();
        }
    }

    fn sync_replication_tracking(&mut self) {
        let voting = self.voting_members();
        self.next_index.retain(|id, _| voting.contains(id));
        self.match_index.retain(|id, _| voting.contains(id));
        let next = self.last_log_index().saturating_add(1);
        for member in voting {
            if member == self.id {
                continue;
            }
            self.next_index.entry(member).or_insert(next);
            self.match_index.entry(member).or_insert(0);
        }
    }

    pub fn snapshot(&self) -> ConsensusSnapshot {
        ConsensusSnapshot {
            id: self.id,
            term: self.state.current_term,
            role: self.role,
            leader_id: self.leader_id,
            commit_index: self.commit_index,
            last_applied: self.last_applied,
            last_log_index: self.last_log_index(),
        }
    }

    pub fn persistent_state(&self) -> &PersistentState {
        &self.state
    }

    pub fn storage(&self) -> &S {
        &self.storage
    }

    pub fn tick(
        &mut self,
        now: u64,
    ) -> Result<Vec<RaftAction>, ConsensusError> {
        let mut actions = Vec::new();
        match self.role {
            Role::Leader => {
                if now >= self.heartbeat_deadline {
                    self.heartbeat_deadline = now
                        .saturating_add(self.heartbeat_interval);
                    self.broadcast_append_entries(&mut actions)?;
                }
            }
            Role::Follower | Role::Candidate => {
                let deadline = match self.election_deadline {
                    Some(deadline) => deadline,
                    None => {
                        let deadline = now
                            .saturating_add(self.next_election_timeout());
                        self.election_deadline = Some(deadline);
                        deadline
                    }
                };
                if now >= deadline && self.is_member(self.id) {
                    self.start_election(now, &mut actions)?;
                }
            }
        }
        Ok(actions)
    }

    pub fn propose(
        &mut self,
        now: u64,
        command: Vec<u8>,
    ) -> Result<(LogIndex, Vec<RaftAction>), ConsensusError> {
        if self.role != Role::Leader {
            return Err(ConsensusError::NotLeader);
        }
        if command.len() > MAX_RAFT_COMMAND_LEN {
            return Err(ConsensusError::InvalidMessage(
                "consensus command is too large",
            ));
        }
        let index = self.append_entry(EntryPayload::Command(command))?;
        self.persist()?;
        let mut actions = Vec::new();
        self.broadcast_append_entries(&mut actions)?;
        if actions.is_empty() && self.voting_members().len() == 1 {
            actions.extend(self.advance_commit()?);
        }
        let _ = now;
        Ok((index, actions))
    }

    pub fn propose_membership(
        &mut self,
        members: Vec<ServerId>,
    ) -> Result<Vec<RaftAction>, ConsensusError> {
        if self.role != Role::Leader {
            return Err(ConsensusError::NotLeader);
        }
        if self.joint_members.is_some() {
            return Err(ConsensusError::InvalidMessage(
                "a membership change is already in progress",
            ));
        }
        validate_member_list(&members)
            .map_err(|_| ConsensusError::InvalidMessage("invalid member list"))?;
        let desired: BTreeSet<ServerId> = members.into_iter().collect();
        if desired == self.members {
            return Ok(Vec::new());
        }
        if !desired.contains(&self.id) {
            return Err(ConsensusError::InvalidMessage(
                "the leader must remain in the proposed membership",
            ));
        }
        self.append_entry(EntryPayload::Config {
            members: desired.iter().copied().collect(),
            joint: true,
        })?;
        self.recompute_membership();
        self.persist()?;
        let mut actions = Vec::new();
        self.broadcast_append_entries(&mut actions)?;
        if self.voting_members().len() == 1 {
            actions.extend(self.advance_commit()?);
        }
        Ok(actions)
    }

    pub fn step(
        &mut self,
        now: u64,
        from: ServerId,
        message: RaftMessage,
    ) -> Result<Vec<RaftAction>, ConsensusError> {
        if !self.is_member(from) || from == self.id {
            return Err(ConsensusError::UnknownMember);
        }
        if message.sender_id() != from {
            return Err(ConsensusError::SenderMismatch);
        }
        let term = message.term();
        if term < self.state.current_term {
            return Ok(match message {
                RaftMessage::RequestVote(_request) => {
                    vec![RaftAction::Send {
                        to: from,
                        message: RaftMessage::RequestVoteResponse(
                            RequestVoteResponse {
                                term: self.state.current_term,
                                voter_id: self.id,
                                vote_granted: false,
                            },
                        ),
                    }]
                }
                RaftMessage::AppendEntries(_request) => {
                    vec![RaftAction::Send {
                        to: from,
                        message: RaftMessage::AppendEntriesResponse(
                            AppendEntriesResponse {
                                term: self.state.current_term,
                                responder_id: self.id,
                                success: false,
                                match_index: 0,
                                conflict_index: 0,
                                conflict_term: 0,
                            },
                        ),
                    }]
                }
                RaftMessage::RequestVoteResponse(_)
                | RaftMessage::AppendEntriesResponse(_) => Vec::new(),
            });
        }
        if term > self.state.current_term {
            self.become_follower(term, None, now)?;
        }
        match message {
            RaftMessage::RequestVote(request) => {
                self.handle_request_vote(now, from, request)
            }
            RaftMessage::RequestVoteResponse(response) => {
                self.handle_request_vote_response(now, from, response)
            }
            RaftMessage::AppendEntries(request) => {
                self.handle_append_entries(now, from, request)
            }
            RaftMessage::AppendEntriesResponse(response) => {
                self.handle_append_entries_response(now, from, response)
            }
        }
    }

    fn handle_request_vote(
        &mut self,
        now: u64,
        from: ServerId,
        request: RequestVote,
    ) -> Result<Vec<RaftAction>, ConsensusError> {
        let up_to_date = self.is_log_up_to_date(
            request.last_log_index,
            request.last_log_term,
        );
        let can_vote = self.state.voted_for.is_none()
            || self.state.voted_for == Some(from);
        let vote_granted = can_vote && up_to_date;
        if vote_granted {
            self.state.voted_for = Some(from);
            self.persist()?;
            self.reset_election_deadline(now);
        }
        Ok(vec![RaftAction::Send {
            to: from,
            message: RaftMessage::RequestVoteResponse(
                RequestVoteResponse {
                    term: self.state.current_term,
                    voter_id: self.id,
                    vote_granted,
                },
            ),
        }])
    }

    fn handle_request_vote_response(
        &mut self,
        now: u64,
        from: ServerId,
        response: RequestVoteResponse,
    ) -> Result<Vec<RaftAction>, ConsensusError> {
        if self.role != Role::Candidate
            || response.term != self.state.current_term
            || !response.vote_granted
        {
            return Ok(Vec::new());
        }
        self.votes.insert(from);
        if self.has_quorum(|id| self.votes.contains(id)) {
            return self.become_leader(now);
        }
        Ok(Vec::new())
    }

    fn handle_append_entries(
        &mut self,
        now: u64,
        from: ServerId,
        request: AppendEntries,
    ) -> Result<Vec<RaftAction>, ConsensusError> {
        if self.role != Role::Follower || self.leader_id != Some(from) {
            self.step_down(Some(from), now);
        } else {
            self.reset_election_deadline(now);
        }
        if request.prev_log_index > 0 && request.prev_log_term == 0 {
            return Ok(vec![self.append_entries_failure(from, 0, 0)]);
        }
        let prev_matches = match self.term_at(request.prev_log_index) {
            Some(term) => term == request.prev_log_term,
            None => false,
        };
        if !prev_matches {
            let (conflict_index, conflict_term) =
                if request.prev_log_index > self.last_log_index() {
                    (self.last_log_index().saturating_add(1), 0)
                } else if let Some(term) =
                    self.term_at(request.prev_log_index)
                {
                    (self.first_index_of_term(term), term)
                } else {
                    (1, 0)
                };
            return Ok(vec![self.append_entries_failure(
                from,
                conflict_index,
                conflict_term,
            )]);
        }
        let mut changed = false;
        for entry in &request.entries {
            let expected = self.last_log_index().saturating_add(1);
            if entry.index > expected {
                return Ok(vec![self.append_entries_failure(
                    from,
                    expected,
                    0,
                )]);
            }
            if entry.index <= self.last_log_index() {
                if self.term_at(entry.index) != Some(entry.term) {
                    self.state.log.truncate((entry.index - 1) as usize);
                    self.state.log.push(entry.clone());
                    changed = true;
                }
            } else {
                self.state.log.push(entry.clone());
                changed = true;
            }
        }
        if changed {
            self.recompute_membership();
            self.persist()?;
        }
        if request.leader_commit > self.commit_index {
            let limit = request
                .leader_commit
                .min(self.last_log_index());
            if limit > self.commit_index {
                self.commit_index = limit;
                let mut actions = Vec::new();
                self.collect_applied(&mut actions);
                return Ok(actions);
            }
        }
        let match_index = request
            .prev_log_index
            .saturating_add(request.entries.len() as u64);
        Ok(vec![RaftAction::Send {
            to: from,
            message: RaftMessage::AppendEntriesResponse(
                AppendEntriesResponse {
                    term: self.state.current_term,
                    responder_id: self.id,
                    success: true,
                    match_index,
                    conflict_index: 0,
                    conflict_term: 0,
                },
            ),
        }])
    }

    fn handle_append_entries_response(
        &mut self,
        now: u64,
        from: ServerId,
        response: AppendEntriesResponse,
    ) -> Result<Vec<RaftAction>, ConsensusError> {
        if self.role != Role::Leader
            || response.term != self.state.current_term
        {
            return Ok(Vec::new());
        }
        let mut actions = Vec::new();
        if response.success {
            let matched = response.match_index.min(self.last_log_index());
            let previous =
                *self.match_index.get(&from).unwrap_or(&0);
            if matched > previous {
                self.match_index.insert(from, matched);
            }
            let next = (*self.match_index.get(&from).unwrap_or(&0))
                .saturating_add(1);
            let next = next.min(self.last_log_index() + 1);
            let previous_next =
                *self.next_index.get(&from).unwrap_or(&1);
            self.next_index
                .insert(from, previous_next.min(next).max(1));
            let applied = self.advance_commit()?;
            let commit_advanced = !applied.is_empty();
            actions.extend(applied);
            if commit_advanced {
                self.broadcast_append_entries(&mut actions)?;
            } else if *self.match_index.get(&from).unwrap_or(&0)
                < self.last_log_index()
            {
                self.send_append_entries(from, now, &mut actions)?;
            }
        } else {
            let current = *self.next_index.get(&from).unwrap_or(&1);
            let suggested = if response.conflict_index > 0 {
                response.conflict_index
            } else {
                current.saturating_sub(1).max(1)
            };
            let next = current.min(suggested).max(1);
            self.next_index.insert(from, next);
            self.send_append_entries(from, now, &mut actions)?;
        }
        Ok(actions)
    }

    fn append_entries_failure(
        &self,
        to: ServerId,
        conflict_index: LogIndex,
        conflict_term: Term,
    ) -> RaftAction {
        RaftAction::Send {
            to,
            message: RaftMessage::AppendEntriesResponse(
                AppendEntriesResponse {
                    term: self.state.current_term,
                    responder_id: self.id,
                    success: false,
                    match_index: 0,
                    conflict_index,
                    conflict_term,
                },
            ),
        }
    }

    fn start_election(
        &mut self,
        now: u64,
        actions: &mut Vec<RaftAction>,
    ) -> Result<(), ConsensusError> {
        self.role = Role::Candidate;
        self.leader_id = None;
        self.state.current_term = self
            .state
            .current_term
            .checked_add(1)
            .ok_or(ConsensusError::InvalidState)?;
        self.state.voted_for = Some(self.id);
        self.votes.clear();
        self.votes.insert(self.id);
        self.next_index.clear();
        self.match_index.clear();
        self.persist()?;
        self.reset_election_deadline(now);
        if self.has_quorum(|id| self.votes.contains(id)) {
            let leader_actions = self.become_leader(now)?;
            actions.extend(leader_actions);
            return Ok(());
        }
        let request = RequestVote {
            term: self.state.current_term,
            candidate_id: self.id,
            last_log_index: self.last_log_index(),
            last_log_term: self.term_at(self.last_log_index()).unwrap_or(0),
        };
        for member in &self.voting_members() {
            if *member != self.id {
                actions.push(RaftAction::Send {
                    to: *member,
                    message: RaftMessage::RequestVote(request.clone()),
                });
            }
        }
        Ok(())
    }

    fn become_leader(
        &mut self,
        now: u64,
    ) -> Result<Vec<RaftAction>, ConsensusError> {
        self.role = Role::Leader;
        self.leader_id = Some(self.id);
        self.votes.clear();
        self.next_index.clear();
        self.match_index.clear();
        let last_log = self.append_entry(EntryPayload::Noop)?;
        self.persist()?;
        for member in &self.voting_members() {
            if *member != self.id {
                self.next_index.insert(*member, last_log + 1);
                self.match_index.insert(*member, 0);
            }
        }
        self.heartbeat_deadline =
            now.saturating_add(self.heartbeat_interval);
        let mut actions = Vec::new();
        if self.voting_members().len() == 1 {
            actions.extend(self.advance_commit()?);
        } else {
            self.broadcast_append_entries(&mut actions)?;
        }
        Ok(actions)
    }

    fn become_follower(
        &mut self,
        term: Term,
        leader: Option<ServerId>,
        now: u64,
    ) -> Result<(), ConsensusError> {
        let term_changed = term > self.state.current_term;
        if term_changed {
            self.state.current_term = term;
            self.state.voted_for = None;
        }
        self.step_down(leader, now);
        if term_changed {
            self.persist()?;
        }
        Ok(())
    }

    fn step_down(&mut self, leader: Option<ServerId>, now: u64) {
        self.role = Role::Follower;
        self.leader_id = leader;
        self.votes.clear();
        self.next_index.clear();
        self.match_index.clear();
        self.reset_election_deadline(now);
    }

    fn reset_election_deadline(&mut self, now: u64) {
        self.election_deadline =
            Some(now.saturating_add(self.next_election_timeout()));
    }

    fn next_election_timeout(&mut self) -> u64 {
        self.rng_state = self
            .rng_state
            .wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.rng_state;
        value = (value ^ (value >> 30))
            .wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27))
            .wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^= value >> 31;
        let span = self
            .election_timeout_max
            .saturating_sub(self.election_timeout_min)
            .saturating_add(1);
        self.election_timeout_min + (value % span)
    }

    fn is_log_up_to_date(
        &self,
        candidate_last_index: LogIndex,
        candidate_last_term: Term,
    ) -> bool {
        let own_last_index = self.last_log_index();
        let own_last_term = self.term_at(own_last_index).unwrap_or(0);
        candidate_last_term > own_last_term
            || (candidate_last_term == own_last_term
                && candidate_last_index >= own_last_index)
    }

    fn term_at(&self, index: LogIndex) -> Option<Term> {
        if index == 0 {
            return Some(0);
        }
        let offset = usize::try_from(index - 1).ok()?;
        self.state.log.get(offset).map(|entry| entry.term)
    }

    fn first_index_of_term(&self, term: Term) -> LogIndex {
        for entry in &self.state.log {
            if entry.term == term {
                return entry.index;
            }
        }
        self.last_log_index()
    }

    fn append_entry(
        &mut self,
        payload: EntryPayload,
    ) -> Result<LogIndex, ConsensusError> {
        let index = self
            .last_log_index()
            .checked_add(1)
            .ok_or(ConsensusError::InvalidState)?;
        self.state.log.push(LogEntry {
            index,
            term: self.state.current_term,
            payload,
        });
        Ok(index)
    }

    fn persist(&mut self) -> Result<(), ConsensusError> {
        self.storage
            .save(&self.state)
            .map_err(|error| ConsensusError::Storage(error.to_string()))
    }

    fn broadcast_append_entries(
        &mut self,
        actions: &mut Vec<RaftAction>,
    ) -> Result<(), ConsensusError> {
        let peers: Vec<ServerId> = self
            .voting_members()
            .into_iter()
            .filter(|member| *member != self.id)
            .collect();
        for peer in peers {
            self.send_append_entries(peer, 0, actions)?;
        }
        Ok(())
    }

    fn send_append_entries(
        &mut self,
        to: ServerId,
        _now: u64,
        actions: &mut Vec<RaftAction>,
    ) -> Result<(), ConsensusError> {
        if self.role != Role::Leader {
            return Ok(());
        }
        let last_index = self.last_log_index();
        let next = (*self.next_index.get(&to).unwrap_or(&(last_index + 1)))
            .clamp(1, last_index + 1);
        self.next_index.insert(to, next);
        let prev_log_index = next - 1;
        let prev_log_term =
            self.term_at(prev_log_index).unwrap_or(0);
        let start = usize::try_from(prev_log_index).unwrap_or(usize::MAX);
        let end = (start + MAX_RAFT_ENTRIES_PER_MESSAGE)
            .min(self.state.log.len());
        let entries = if start < self.state.log.len() {
            self.state.log[start..end].to_vec()
        } else {
            Vec::new()
        };
        actions.push(RaftAction::Send {
            to,
            message: RaftMessage::AppendEntries(AppendEntries {
                term: self.state.current_term,
                leader_id: self.id,
                prev_log_index,
                prev_log_term,
                leader_commit: self.commit_index,
                entries,
            }),
        });
        Ok(())
    }

    fn advance_commit(
        &mut self,
    ) -> Result<Vec<RaftAction>, ConsensusError> {
        let mut actions = Vec::new();
        if self.role != Role::Leader {
            return Ok(actions);
        }
        let last_index = self.last_log_index();
        let mut highest_committable = self.commit_index;
        for index in (self.commit_index + 1)..=last_index {
            if self.term_at(index) != Some(self.state.current_term) {
                continue;
            }
            let replicated = |member: &ServerId| {
                let matched = if *member == self.id {
                    last_index
                } else {
                    *self.match_index.get(member).unwrap_or(&0)
                };
                matched >= index
            };
            if self.has_quorum(replicated) {
                highest_committable = index;
            }
        }
        if highest_committable > self.commit_index {
            self.commit_index = highest_committable;
            self.collect_applied(&mut actions);
        }
        if self.role == Role::Leader
            && self.commit_index
                >= self.joint_config_index.unwrap_or(LogIndex::MAX)
        {
            if let Some(joint) = self.joint_members.clone() {
                self.append_entry(EntryPayload::Config {
                    members: joint.iter().copied().collect(),
                    joint: false,
                })?;
                self.recompute_membership();
                self.persist()?;
                self.broadcast_append_entries(&mut actions)?;
                if self.voting_members().len() == 1 {
                    let last = self.last_log_index();
                    self.commit_index = self.commit_index.max(last);
                    self.collect_applied(&mut actions);
                }
            }
        }
        Ok(actions)
    }

    fn collect_applied(&mut self, actions: &mut Vec<RaftAction>) {
        while self.last_applied < self.commit_index {
            let next = self.last_applied + 1;
            let Some(entry) = self.state.log.get((next - 1) as usize) else {
                break;
            };
            self.last_applied = next;
            actions.push(RaftAction::Applied {
                index: entry.index,
                term: entry.term,
                payload: entry.payload.clone(),
            });
        }
    }
}

fn id_seed(id: &ServerId) -> u64 {
    let mut seed = 0xcbf2_9ce4_8422_2325u64;
    for byte in id.0 {
        seed ^= u64::from(byte);
        seed = seed.wrapping_mul(0x0000_0100_0000_01b3);
    }
    seed
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn is_empty(&self) -> bool {
        self.offset == self.bytes.len()
    }

    fn bytes(&mut self, length: usize) -> Result<&'a [u8], ConsensusError> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or(ConsensusError::InvalidMessage("length overflow"))?;
        if end > self.bytes.len() {
            return Err(ConsensusError::InvalidMessage(
                "truncated message",
            ));
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, ConsensusError> {
        Ok(self.bytes(1)?[0])
    }

    fn bool(&mut self) -> Result<bool, ConsensusError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ConsensusError::InvalidMessage(
                "invalid boolean encoding",
            )),
        }
    }

    fn u16(&mut self) -> Result<u16, ConsensusError> {
        let bytes = self.bytes(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, ConsensusError> {
        let bytes = self.bytes(4)?;
        Ok(u32::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]))
    }

    fn u64(&mut self) -> Result<u64, ConsensusError> {
        let bytes = self.bytes(8)?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(raw))
    }

    fn server_id(&mut self) -> Result<ServerId, ConsensusError> {
        let bytes = self.bytes(16)?;
        let mut raw = [0u8; 16];
        raw.copy_from_slice(bytes);
        Ok(ServerId(raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> ServerId {
        ServerId([byte; 16])
    }

    fn config(member: u8, members: &[u8], seed: u64) -> ConsensusConfig {
        let mut config = ConsensusConfig::new(
            id(member),
            members.iter().copied().map(id).collect(),
        );
        config.seed = seed;
        config
    }

    struct Cluster {
        nodes: Vec<RaftNode<MemoryStorage>>,
        now: u64,
    }

    impl Cluster {
        fn new(count: u8) -> Self {
            let members: Vec<u8> = (1..=count).collect();
            let nodes = members
                .iter()
                .enumerate()
                .map(|(index, member)| {
                    RaftNode::new(
                        config(
                            *member,
                            &members,
                            0x1000 + index as u64 * 17,
                        ),
                        MemoryStorage::default(),
                    )
                    .expect("node")
                })
                .collect();
            Self { nodes, now: 0 }
        }

        fn deliver(&mut self, actions: Vec<RaftAction>) -> Vec<RaftAction> {
            let mut queue = std::collections::VecDeque::from(actions);
            let mut applied = Vec::new();
            let mut rounds = 0usize;
            while let Some(action) = queue.pop_front() {
                rounds += 1;
                assert!(rounds < 20_000, "message delivery loop");
                match action {
                    RaftAction::Applied { .. } => applied.push(action),
                    RaftAction::Send { to, message } => {
                        let Some(target) =
                            self.nodes.iter_mut().find(|node| node.id() == to)
                        else {
                            continue;
                        };
                        let from = message.sender_id();
                        let responses = target
                            .step(self.now, from, message)
                            .expect("step");
                        queue.extend(responses);
                    }
                }
            }
            applied
        }

        fn tick_all(&mut self, ticks: u64) -> Vec<RaftAction> {
            let mut applied = Vec::new();
            for _ in 0..ticks {
                self.now += 1;
                let actions: Vec<_> = self
                    .nodes
                    .iter_mut()
                    .flat_map(|node| {
                        node.tick(self.now).expect("tick")
                    })
                    .collect();
                applied.extend(self.deliver(actions));
            }
            applied
        }

    }

    #[test]
    fn single_node_elects_itself_and_commits_proposals() {
        let mut node = RaftNode::new(
            config(1, &[1], 7),
            MemoryStorage::default(),
        )
        .expect("node");
        let mut actions = Vec::new();
        for now in 0..=4_000 {
            actions.extend(node.tick(now).expect("tick"));
            if node.role() == Role::Leader {
                break;
            }
        }
        assert_eq!(node.role(), Role::Leader);
        assert_eq!(node.leader_id(), Some(id(1)));
        let (index, proposal_actions) = node
            .propose(5_000, b"hello".to_vec())
            .expect("propose");
        actions.extend(proposal_actions);
        assert_eq!(index, 2);
        assert_eq!(node.commit_index(), 2);
        assert!(actions.iter().any(|action| matches!(
            action,
            RaftAction::Applied {
                index: 2,
                payload: EntryPayload::Command(command),
                ..
            } if command == b"hello"
        )));
    }

    #[test]
    fn three_nodes_elect_one_leader_and_replicate_committed_commands() {
        let mut cluster = Cluster::new(3);
        cluster.tick_all(4_000);
        let leaders: Vec<ServerId> = cluster
            .nodes
            .iter()
            .filter(|node| node.role() == Role::Leader)
            .map(RaftNode::id)
            .collect();
        assert_eq!(leaders.len(), 1, "leaders: {leaders:?}");
        assert_eq!(
            cluster
                .nodes
                .iter()
                .map(|node| node.term())
                .collect::<BTreeSet<_>>()
                .len(),
            1
        );

        let leader_index = cluster
            .nodes
            .iter()
            .position(|node| node.role() == Role::Leader)
            .expect("leader");
        let (proposal_index, actions) = cluster.nodes[leader_index]
            .propose(cluster.now, b"register".to_vec())
            .expect("propose");
        cluster.deliver(actions);
        for node in &cluster.nodes {
            assert!(
                node.commit_index() >= proposal_index,
                "{} committed at {}",
                node.id(),
                node.commit_index()
            );
            assert!(node.last_applied() >= proposal_index);
        }
        cluster.tick_all(1);
        for node in &cluster.nodes {
            assert_eq!(node.commit_index(), proposal_index);
            assert_eq!(node.last_applied(), proposal_index);
        }
    }

    #[test]
    fn partitioned_leader_cannot_commit_without_quorum_and_steps_down() {
        let mut cluster = Cluster::new(3);
        cluster.tick_all(4_000);
        let leader_index = cluster
            .nodes
            .iter()
            .position(|node| node.role() == Role::Leader)
            .expect("leader");
        let old_term = cluster.nodes[leader_index].term();
        let before = cluster.nodes[leader_index].commit_index();
        let (index, actions) = cluster.nodes[leader_index]
            .propose(cluster.now, b"lost".to_vec())
            .expect("propose");
        assert!(index > before);
        assert!(cluster.nodes[leader_index].commit_index() < index);
        assert!(actions.iter().all(|action| matches!(
            action,
            RaftAction::Send { .. }
        )));

        for _ in 0..4_000 {
            cluster.now += 1;
            let actions: Vec<RaftAction> = cluster
                .nodes
                .iter_mut()
                .enumerate()
                .filter(|(position, _)| *position != leader_index)
                .flat_map(|(_, node)| {
                    node.tick(cluster.now).expect("tick")
                })
                .collect();
            collect_actions_between(
                &mut cluster.nodes,
                leader_index,
                &actions,
                cluster.now,
            );
            if cluster.nodes.iter().enumerate().any(|(position, node)| {
                position != leader_index && node.role() == Role::Leader
            }) {
                break;
            }
        }
        let (new_leader_id, new_leader_term) = cluster
            .nodes
            .iter()
            .enumerate()
            .find(|(position, node)| {
                *position != leader_index && node.role() == Role::Leader
            })
            .map(|(_, node)| (node.id(), node.term()))
            .expect("new leader");
        assert!(new_leader_term > old_term);

        let message = RaftMessage::AppendEntries(AppendEntries {
            term: new_leader_term,
            leader_id: new_leader_id,
            prev_log_index: 0,
            prev_log_term: 0,
            leader_commit: 0,
            entries: Vec::new(),
        });
        let actions = cluster.nodes[leader_index]
            .step(cluster.now, new_leader_id, message)
            .expect("step");
        assert_eq!(
            cluster.nodes[leader_index].role(),
            Role::Follower
        );
        assert_eq!(
            cluster.nodes[leader_index].term(),
            new_leader_term
        );
        assert!(!actions.is_empty());
    }

    fn collect_actions_between(
        nodes: &mut [RaftNode<MemoryStorage>],
        excluded: usize,
        actions: &[RaftAction],
        now: u64,
    ) -> bool {
        let mut queue: std::collections::VecDeque<RaftAction> =
            actions.iter().cloned().collect();
        let mut any = false;
        while let Some(action) = queue.pop_front() {
            if let RaftAction::Send { to, message } = action {
                let Some((position, target)) = nodes
                    .iter_mut()
                    .enumerate()
                    .find(|(_, node)| node.id() == to)
                else {
                    continue;
                };
                if position == excluded {
                    continue;
                }
                any = true;
                let responses = target
                    .step(now, message.sender_id(), message)
                    .expect("step");
                queue.extend(responses);
            }
        }
        any
    }

    #[test]
    fn persistent_vote_survives_restart_and_prevents_double_vote() {
        let storage = MemoryStorage::default();
        let mut node = RaftNode::new(
            config(1, &[1, 2, 3], 1),
            storage.clone(),
        )
        .expect("node");
        let request = RaftMessage::RequestVote(RequestVote {
            term: 1,
            candidate_id: id(2),
            last_log_index: 0,
            last_log_term: 0,
        });
        let actions = node
            .step(100, id(2), request.clone())
            .expect("vote");
        assert!(matches!(
            &actions[0],
            RaftAction::Send {
                message: RaftMessage::RequestVoteResponse(response),
                ..
            } if response.vote_granted
        ));
        drop(node);

        let mut restarted = RaftNode::new(
            config(1, &[1, 2, 3], 1),
            storage,
        )
        .expect("restarted");
        let other = RaftMessage::RequestVote(RequestVote {
            term: 1,
            candidate_id: id(3),
            last_log_index: 0,
            last_log_term: 0,
        });
        let actions =
            restarted.step(200, id(3), other).expect("other vote");
        assert!(matches!(
            &actions[0],
            RaftAction::Send {
                message: RaftMessage::RequestVoteResponse(response),
                ..
            } if !response.vote_granted
        ));
    }

    #[test]
    fn follower_rejects_conflicting_entries_and_truncates_to_leader() {
        let mut follower = RaftNode::new(
            config(2, &[1, 2, 3], 1),
            MemoryStorage::default(),
        )
        .expect("follower");
        let first = RaftMessage::AppendEntries(AppendEntries {
            term: 1,
            leader_id: id(1),
            prev_log_index: 0,
            prev_log_term: 0,
            leader_commit: 0,
            entries: vec![
                LogEntry {
                    index: 1,
                    term: 1,
                    payload: EntryPayload::Command(b"a".to_vec()),
                },
                LogEntry {
                    index: 2,
                    term: 1,
                    payload: EntryPayload::Command(b"b".to_vec()),
                },
            ],
        });
        let _ = follower.step(10, id(1), first).expect("append");
        assert_eq!(follower.last_log_index(), 2);
        let conflict = RaftMessage::AppendEntries(AppendEntries {
            term: 2,
            leader_id: id(1),
            prev_log_index: 1,
            prev_log_term: 1,
            leader_commit: 0,
            entries: vec![LogEntry {
                index: 2,
                term: 2,
                payload: EntryPayload::Command(b"c".to_vec()),
            }],
        });
        let _ = follower
            .step(20, id(1), conflict)
            .expect("conflict");
        assert_eq!(follower.term(), 2);
        assert_eq!(follower.last_log_index(), 2);
        assert_eq!(
            follower.persistent_state().log[1].payload,
            EntryPayload::Command(b"c".to_vec())
        );
    }

    #[test]
    fn wire_messages_round_trip_and_reject_malformed_frames() {
        let messages = [
            RaftMessage::RequestVote(RequestVote {
                term: 7,
                candidate_id: id(1),
                last_log_index: 4,
                last_log_term: 6,
            }),
            RaftMessage::RequestVoteResponse(RequestVoteResponse {
                term: 7,
                voter_id: id(2),
                vote_granted: true,
            }),
            RaftMessage::AppendEntries(AppendEntries {
                term: 7,
                leader_id: id(1),
                prev_log_index: 4,
                prev_log_term: 6,
                leader_commit: 3,
                entries: vec![
                    LogEntry {
                        index: 5,
                        term: 7,
                        payload: EntryPayload::Noop,
                    },
                    LogEntry {
                        index: 6,
                        term: 7,
                        payload: EntryPayload::Command(
                            b"payload".to_vec(),
                        ),
                    },
                ],
            }),
            RaftMessage::AppendEntriesResponse(
                AppendEntriesResponse {
                    term: 7,
                    responder_id: id(3),
                    success: false,
                    match_index: 0,
                    conflict_index: 5,
                    conflict_term: 7,
                },
            ),
        ];
        for message in messages {
            let encoded = message.encode();
            assert_eq!(
                RaftMessage::decode(&encoded).expect("decode"),
                message
            );
        }
        let mut bad = RaftMessage::RequestVote(RequestVote {
            term: 1,
            candidate_id: id(1),
            last_log_index: 0,
            last_log_term: 0,
        })
        .encode();
        bad[0] = 0;
        assert!(matches!(
            RaftMessage::decode(&bad),
            Err(ConsensusError::InvalidMessage(_))
        ));
        let mut truncated = RaftMessage::RequestVote(RequestVote {
            term: 1,
            candidate_id: id(1),
            last_log_index: 0,
            last_log_term: 0,
        })
        .encode();
        truncated.pop();
        assert!(matches!(
            RaftMessage::decode(&truncated),
            Err(ConsensusError::InvalidMessage(_))
        ));
    }

    #[test]
    fn rejects_unknown_sender_and_invalid_configuration() {
        let mut node = RaftNode::new(
            config(1, &[1, 2, 3], 1),
            MemoryStorage::default(),
        )
        .expect("node");
        let message = RaftMessage::RequestVote(RequestVote {
            term: 1,
            candidate_id: id(9),
            last_log_index: 0,
            last_log_term: 0,
        });
        assert_eq!(
            node.step(1, id(9), message),
            Err(ConsensusError::UnknownMember)
        );
        let invalid = ConsensusConfig {
            id: id(1),
            members: vec![id(2)],
            election_timeout_min: 100,
            election_timeout_max: 50,
            heartbeat_interval: 10,
            seed: 1,
        };
        assert!(matches!(
            RaftNode::new(invalid, MemoryStorage::default()),
            Err(ConsensusError::InvalidConfig(_))
        ));
    }

    #[test]
    fn persistent_state_round_trip_detects_corruption() {
        let state = PersistentState {
            current_term: 9,
            voted_for: Some(id(2)),
            log: vec![
                LogEntry {
                    index: 1,
                    term: 7,
                    payload: EntryPayload::Noop,
                },
                LogEntry {
                    index: 2,
                    term: 9,
                    payload: EntryPayload::Command(b"cmd".to_vec()),
                },
            ],
        };
        let encoded = state.encode().expect("encode");
        assert_eq!(
            PersistentState::decode(&encoded).expect("decode"),
            state
        );
        let mut bad = encoded.clone();
        let middle = bad.len() / 2;
        bad[middle] ^= 0x40;
        assert_eq!(
            PersistentState::decode(&bad),
            Err(ConsensusError::InvalidState)
        );
        assert_eq!(
            PersistentState::decode(&encoded[..encoded.len() - 1]),
            Err(ConsensusError::InvalidState)
        );
    }

    #[test]
    fn file_storage_atomically_persists_and_restores_state() {
        let path = std::env::temp_dir().join(format!(
            "bincore-raft-test-{}-{}.state",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let mut storage = FileRaftStorage::new(&path);
        assert_eq!(
            storage.load().expect("missing file is empty"),
            PersistentState::default()
        );
        let mut node = RaftNode::new(
            config(1, &[1, 2, 3], 5),
            storage.clone(),
        )
        .expect("node");
        let _ = node
            .step(
                10,
                id(2),
                RaftMessage::RequestVote(RequestVote {
                    term: 3,
                    candidate_id: id(2),
                    last_log_index: 0,
                    last_log_term: 0,
                }),
            )
            .expect("vote");
        drop(node);
        let restarted = RaftNode::new(
            config(1, &[1, 2, 3], 5),
            storage.clone(),
        )
        .expect("restart");
        assert_eq!(restarted.term(), 3);
        assert_eq!(
            restarted.persistent_state().voted_for,
            Some(id(2))
        );
        let stale = RaftNode::new(config(1, &[1, 2, 3], 5), storage)
            .expect("stale");
        assert_eq!(stale.term(), 3);
        let _ = fs::remove_file(&path);
    }

    fn deliver_members(
        nodes: &mut [RaftNode<MemoryStorage>],
        actions: Vec<RaftAction>,
        allowed: &[ServerId],
    ) -> Vec<RaftAction> {
        let mut queue = std::collections::VecDeque::from(actions);
        let mut applied = Vec::new();
        let mut rounds = 0usize;
        while let Some(action) = queue.pop_front() {
            rounds += 1;
            assert!(rounds < 20_000, "message delivery loop");
            match action {
                RaftAction::Applied { .. } => applied.push(action),
                RaftAction::Send { to, message } => {
                    if !allowed.contains(&to) {
                        continue;
                    }
                    let Some(target) =
                        nodes.iter_mut().find(|node| node.id() == to)
                    else {
                        continue;
                    };
                    let from = message.sender_id();
                    let responses =
                        target.step(1_000_000 + rounds as u64, from, message)
                        .expect("step");
                    queue.extend(responses);
                }
            }
        }
        applied
    }

    fn membership_cluster() -> (Cluster, usize) {
        let mut cluster = Cluster::new(3);
        cluster.tick_all(4_000);
        cluster.nodes.push(
            RaftNode::new(
                config(4, &[1, 2, 3, 4], 0x9944),
                MemoryStorage::default(),
            )
            .expect("new member"),
        );
        cluster.tick_all(1);
        let leader = cluster
            .nodes
            .iter()
            .position(|node| node.role() == Role::Leader)
            .expect("leader");
        (cluster, leader)
    }

    #[test]
    fn joint_membership_requires_both_majorities_and_finalizes() {
        let (mut cluster, leader) = membership_cluster();
        let before = cluster.nodes[leader].commit_index();
        let actions = cluster.nodes[leader]
            .propose_membership(vec![id(1), id(2), id(3), id(4)])
            .expect("joint proposal");
        assert!(cluster.nodes[leader].membership_change_in_progress());
        let leader_id = cluster.nodes[leader].id();

        let old_majority_only =
            deliver_members(
                &mut cluster.nodes,
                actions,
                &[leader_id, id(2)],
            );
        assert!(
            old_majority_only.iter().all(|action| !matches!(
                action,
                RaftAction::Applied {
                    payload: EntryPayload::Config { .. },
                    ..
                }
            )),
            "new member majority is still missing"
        );
        assert_eq!(cluster.nodes[leader].commit_index(), before);
        assert!(cluster.nodes[leader].membership_change_in_progress());

        loop {
            cluster.tick_all(1);
            let committed_joint = cluster.nodes[leader].commit_index() >= before + 1;
            if committed_joint
                && !cluster.nodes[leader].membership_change_in_progress()
                && cluster.nodes[leader].members()
                    == vec![id(1), id(2), id(3), id(4)]
            {
                break;
            }
        }
        let final_entry = cluster.nodes[leader]
            .persistent_state()
            .log
            .iter()
            .rev()
            .find_map(|entry| match &entry.payload {
                EntryPayload::Config { members, joint: false } => {
                    Some(members.clone())
                }
                _ => None,
            })
            .expect("final configuration entry");
        assert_eq!(final_entry, vec![id(1), id(2), id(3), id(4)]);
        let storage = cluster.nodes[leader].storage().clone();
        let restarted = RaftNode::new(
            config(1, &[1, 2, 3], 0x1000),
            storage,
        )
        .expect("restart from persisted configuration");
        assert_eq!(
            restarted.members(),
            vec![id(1), id(2), id(3), id(4)]
        );
        assert!(!restarted.membership_change_in_progress());
    }

    #[test]
    fn membership_changes_reject_invalid_lists_and_concurrent_proposals() {
        let (mut cluster, leader) = membership_cluster();
        let log_index = cluster.nodes[leader].last_log_index();
        assert!(matches!(
            cluster.nodes[leader].propose_membership(Vec::new()),
            Err(ConsensusError::InvalidMessage(_))
        ));
        assert!(matches!(
            cluster.nodes[leader]
                .propose_membership(vec![id(1), id(2), id(2)]),
            Err(ConsensusError::InvalidMessage(_))
        ));
        assert!(matches!(
            cluster.nodes[leader].propose_membership(vec![id(4)]),
            Err(ConsensusError::InvalidMessage(_))
        ));
        assert_eq!(
            cluster.nodes[leader].last_log_index(),
            log_index
        );
        assert_eq!(
            cluster.nodes[leader]
                .propose_membership(vec![id(1), id(2), id(3)])
                .expect("unchanged membership"),
            Vec::new()
        );
        cluster.nodes[leader]
            .propose_membership(vec![id(1), id(2), id(3), id(4)])
            .expect("joint proposal");
        assert!(matches!(
            cluster.nodes[leader]
                .propose_membership(vec![id(1), id(2), id(3)]),
            Err(ConsensusError::InvalidMessage(_))
        ));
    }
}
