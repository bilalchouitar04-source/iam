use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UserState {
    Present,
    Absent,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum KeyType {
    #[default]
    SshEd25519,
    EcdsaSha2Nistp256,
    SshRsaSha2512,
}

impl KeyType {
    pub fn as_authorized_prefix(&self) -> &'static str {
        match self {
            Self::SshEd25519 => "ssh-ed25519",
            Self::EcdsaSha2Nistp256 => "ecdsa-sha2-nistp256",
            Self::SshRsaSha2512 => "rsa-sha2-512",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshKey {
    pub name: String,
    #[serde(default)]
    pub key_type: KeyType,
    /// Public key line (type + base64 [+ optional comment]). Type prefix must match key_type and be in the allowlist.
    pub public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserSpec {
    pub name: String,
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub primary_group: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default = "default_shell")]
    pub shell: String,
    #[serde(default)]
    pub gecos: Option<String>,
    #[serde(default = "default_present")]
    pub state: UserState,
    #[serde(default)]
    pub ssh_keys: Vec<SshKey>,
    /// Manage authorized_keys even when ssh_keys is empty (set true with ssh_keys: [] to revoke all keys).
    #[serde(default)]
    pub manage_ssh_keys: bool,
    /// If true, this user is protected from removal/lockout and must retain sudo/admin access safeguards.
    #[serde(default)]
    pub break_glass: bool,
}

fn default_shell() -> String {
    "/bin/bash".to_string()
}
fn default_present() -> UserState {
    UserState::Present
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupSpec {
    pub name: String,
    #[serde(default)]
    pub gid: Option<u32>,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default = "default_present")]
    pub state: UserState,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AclSpec {
    pub path: String,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    pub perms: String,
    #[serde(default)]
    pub default_entry: bool,
    #[serde(default)]
    pub recursive: bool,
}

impl AclSpec {
    /// Canonical ACL rule string in setfacl notation (e.g. "u:alice:rwx" or "d:g:devs:r-x").
    pub fn rule_string(&self) -> String {
        let kind = if self.user.is_some() { "u" } else { "g" };
        let name = self
            .user
            .as_deref()
            .or(self.group.as_deref())
            .unwrap_or_default();
        if self.default_entry {
            format!("d:{kind}:{name}:{}", self.perms)
        } else {
            format!("{kind}:{name}:{}", self.perms)
        }
    }

    pub fn setfacl_arg(&self) -> String {
        self.rule_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SudoMode {
    #[default]
    None,
    Limited,
    Full,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SudoSpec {
    #[serde(default)]
    pub mode: SudoMode,
    /// Commands allowed when mode == Limited. Must be absolute paths (e.g. /usr/bin/systemctl).
    #[serde(default)]
    pub allowed_commands: Vec<String>,
    #[serde(default)]
    pub nopasswd: bool,
    /// Optional runas user, default root.
    #[serde(default = "default_runas")]
    pub runas: String,
}

fn default_runas() -> String {
    "root".to_string()
}

impl Default for SudoSpec {
    fn default() -> Self {
        Self {
            mode: SudoMode::None,
            allowed_commands: Vec::new(),
            nopasswd: false,
            runas: default_runas(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleSpec {
    pub name: String,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub sudo: SudoSpec,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostSpec {
    pub name: String,
    pub address: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub ssh_user: String,
    #[serde(default)]
    pub identity_file: Option<String>,
    /// Optional labels for selection.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

fn default_port() -> u16 {
    22
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyMeta {
    pub name: String,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub description: Option<String>,
}

fn default_version() -> String {
    "1".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Policy {
    pub meta: PolicyMeta,
    #[serde(default)]
    pub break_glass_users: Vec<String>,
    #[serde(default)]
    pub users: Vec<UserSpec>,
    #[serde(default)]
    pub groups: Vec<GroupSpec>,
    #[serde(default)]
    pub roles: Vec<RoleSpec>,
    #[serde(default)]
    pub hosts: Vec<HostSpec>,
    /// Role assignments by user name.
    #[serde(default)]
    pub assignments: BTreeMap<String, Vec<String>>,
    /// POSIX ACL rules to enforce via setfacl.
    #[serde(default)]
    pub acls: Vec<AclSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyBundle {
    pub policy: Policy,
    #[serde(default)]
    pub source_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredPolicy {
    pub id: String,
    pub name: String,
    pub version: String,
    pub created_at: DateTime<Utc>,
    pub policy: Policy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostStatus {
    Unknown,
    Ok,
    Drifted,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostRecord {
    pub host: HostSpec,
    pub last_seen: Option<DateTime<Utc>>,
    pub status: HostStatus,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    CreateUser,
    UpdateUser,
    RemoveUser,
    CreateGroup,
    UpdateGroup,
    RemoveGroup,
    UpdateSudoers,
    RemoveSudoers,
    UpdateAuthorizedKeys,
    UpdateAcl,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlannedChange {
    pub kind: ChangeKind,
    pub target: String,
    pub details: String,
    pub destructive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommandResult {
    pub command: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandResult {
    pub fn ok(&self) -> bool {
        self.exit_code == 0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObservedState {
    pub host: String,
    pub users: BTreeMap<String, ObservedUser>,
    pub groups: BTreeMap<String, ObservedGroup>,
    pub sudoers_files: BTreeMap<String, String>,
    pub authorized_keys: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub acls: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ObservedUser {
    pub name: String,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub primary_group: Option<String>,
    pub shell: Option<String>,
    pub gecos: Option<String>,
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ObservedGroup {
    pub name: String,
    pub gid: Option<u32>,
    pub members: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DriftKind {
    MissingUser,
    ExtraUser,
    UserMismatch,
    MissingGroup,
    ExtraGroup,
    GroupMismatch,
    SudoMismatch,
    AuthorizedKeysMismatch,
    AclMismatch,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriftItem {
    pub kind: DriftKind,
    pub target: String,
    pub details: String,
}
