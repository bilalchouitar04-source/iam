use async_trait::async_trait;
use iam_core::diff::{DesiredState, desired_group_members};
use iam_core::error::{IamError, Result};
use iam_core::model::*;
use iam_core::service::HostExecutor;
use iam_core::validation::{
    ensure_not_break_glass_target, is_break_glass, validate_acl, validate_group, validate_user,
};
use russh::client;
use russh::keys::{
    Error as RusshKeyError, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate,
    check_known_hosts_path, load_secret_key,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, info, warn};

use crate::util::{
    build_observed_state, ensure_managed_sudoers_filename, ensure_safe_abs_path,
    ensure_safe_name_token, parse_authorized_keys, parse_getfacl_blocks, shell_single_quote,
};

/// SSH executor using russh. Executes commands remotely over a persistent SSH session per
/// observe/apply run and applies policy changes with strict argument quoting.
/// Expects key-based auth (identity_file) and a remote user with privileges (root, or sudo -n).
#[derive(Debug, Clone)]
pub struct SshExecutor {
    pub known_hosts_policy: KnownHostsPolicy,
    pub connect_timeout_secs: u64,
    pub command_timeout_secs: u64,
    /// Optional explicit known_hosts file path (mainly for testing or custom deployments).
    /// When None, Strict checks both ~/.ssh/known_hosts and /etc/ssh/ssh_known_hosts.
    pub known_hosts_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownHostsPolicy {
    /// Accept any host key. Dangerous (MITM risk); only for explicit bootstrap/testing.
    AcceptAll,
    /// Strictly verify host keys against known_hosts (user ~/.ssh/known_hosts and /etc/ssh/ssh_known_hosts).
    Strict,
}

impl Default for SshExecutor {
    fn default() -> Self {
        Self {
            known_hosts_policy: KnownHostsPolicy::Strict,
            connect_timeout_secs: 10,
            command_timeout_secs: 60,
            known_hosts_file: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostKeyCheck {
    Match,
    NoMatch,
    Changed,
}

fn check_known_hosts_file(
    path: &Path,
    host: &str,
    port: u16,
    pubkey: &russh::keys::PublicKey,
) -> HostKeyCheck {
    match check_known_hosts_path(host, port, pubkey, path) {
        Ok(true) => HostKeyCheck::Match,
        Ok(false) => HostKeyCheck::NoMatch,
        Err(RusshKeyError::KeyChanged { line }) => {
            warn!(path = %path.display(), line, host, port, "SSH host key MISMATCH (key changed)");
            HostKeyCheck::Changed
        }
        Err(e) => {
            debug!(path = %path.display(), error = %e, "known_hosts lookup error");
            HostKeyCheck::NoMatch
        }
    }
}

fn verify_known_hosts_sync(
    host: &str,
    port: u16,
    pubkey: &russh::keys::PublicKey,
    override_file: Option<&Path>,
) -> bool {
    if let Some(p) = override_file {
        return check_known_hosts_file(p, host, port, pubkey) == HostKeyCheck::Match;
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        candidates.push(PathBuf::from(home).join(".ssh/known_hosts"));
    }
    candidates.push(PathBuf::from("/etc/ssh/ssh_known_hosts"));

    let mut any_match = false;
    for p in &candidates {
        match check_known_hosts_file(p, host, port, pubkey) {
            HostKeyCheck::Changed => return false,
            HostKeyCheck::Match => any_match = true,
            HostKeyCheck::NoMatch => {}
        }
    }
    any_match
}

struct ClientHandler {
    policy: KnownHostsPolicy,
    host_address: String,
    port: u16,
    known_hosts_file: Option<PathBuf>,
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        match self.policy {
            KnownHostsPolicy::AcceptAll => Ok(true),
            KnownHostsPolicy::Strict => {
                let pubkey = match server_public_key {
                    PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
                    PublicKeyOrCertificate::Certificate(_) => {
                        warn!(host = %self.host_address, "Strict known_hosts: refusing non-plain host key");
                        return Ok(false);
                    }
                };
                let host = self.host_address.clone();
                let port = self.port;
                let kh = self.known_hosts_file.clone();
                let matched = tokio::task::spawn_blocking(move || {
                    verify_known_hosts_sync(&host, port, &pubkey, kh.as_deref())
                })
                .await
                .unwrap_or(false);
                if !matched {
                    warn!(host = %self.host_address, port = self.port, "Strict known_hosts: host key not trusted");
                }
                Ok(matched)
            }
        }
    }
}

struct SshSession {
    handle: client::Handle<ClientHandler>,
    sudo_prefix: &'static str,
    command_timeout: Duration,
}

impl SshSession {
    fn sudo_wrap(&self, body: &str) -> String {
        format!("{}{}", self.sudo_prefix, body)
    }

    async fn exec_script(&self, command: &str, stdin_data: Option<&[u8]>) -> Result<CommandResult> {
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| IamError::Transport(format!("ssh channel open failed: {e}")))?;
        channel
            .exec(true, command)
            .await
            .map_err(|e| IamError::Transport(format!("ssh exec failed: {e}")))?;

        if let Some(data) = stdin_data {
            channel
                .data(data)
                .await
                .map_err(|e| IamError::Transport(format!("ssh stdin write failed: {e}")))?;
        }
        channel
            .eof()
            .await
            .map_err(|e| IamError::Transport(format!("ssh eof failed: {e}")))?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code: i32 = -1;
        let deadline = tokio::time::Instant::now() + self.command_timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(IamError::Transport(format!(
                    "remote command timed out after {}s: {}",
                    self.command_timeout.as_secs(),
                    command
                )));
            }
            let next = tokio::time::timeout(remaining, channel.wait()).await;
            let msg = match next {
                Ok(m) => m,
                Err(_) => {
                    return Err(IamError::Transport(format!(
                        "remote command timed out after {}s: {}",
                        self.command_timeout.as_secs(),
                        command
                    )));
                }
            };
            let Some(msg) = msg else { break };
            match msg {
                russh::ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                russh::ChannelMsg::ExtendedData { data, ext } => {
                    if ext == 1 {
                        stderr.extend_from_slice(&data);
                    } else {
                        stdout.extend_from_slice(&data);
                    }
                }
                russh::ChannelMsg::ExitStatus { exit_status } => {
                    exit_code = exit_status as i32;
                }
                // Do not break on Eof: ExitStatus may arrive just before Close.
                russh::ChannelMsg::Close => break,
                _ => {}
            }
        }
        let _ = channel.close().await;
        Ok(CommandResult {
            command: command.to_string(),
            exit_code,
            stdout: String::from_utf8_lossy(&stdout).to_string(),
            stderr: String::from_utf8_lossy(&stderr).to_string(),
        })
    }

    fn build_sudo_args_cmd(&self, program: &str, args: &[&str]) -> Result<String> {
        if program.is_empty()
            || !program
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '/' || c == '-')
        {
            return Err(IamError::Validation(format!(
                "unsafe remote program name: {program}"
            )));
        }
        let mut cmd = String::from(program);
        for a in args {
            cmd.push(' ');
            cmd.push_str(&shell_single_quote(a));
        }
        Ok(self.sudo_wrap(&cmd))
    }

    async fn exec_sudo_args(&self, program: &str, args: &[&str]) -> Result<CommandResult> {
        let cmd = self.build_sudo_args_cmd(program, args)?;
        self.exec_script(&cmd, None).await
    }

    async fn exec_sudo_args_ok(&self, program: &str, args: &[&str]) -> Result<CommandResult> {
        let res = self.exec_sudo_args(program, args).await?;
        if !res.ok() {
            return Err(IamError::Transport(format!(
                "remote {} failed (exit {}): {} {}",
                program,
                res.exit_code,
                res.stderr.trim(),
                res.stdout.trim()
            )));
        }
        Ok(res)
    }

    async fn exec_sudo_shell(&self, script: &str, positional: &[&str]) -> Result<CommandResult> {
        self.exec_sudo_shell_stdin(script, positional, None).await
    }

    async fn exec_sudo_shell_stdin(
        &self,
        script: &str,
        positional: &[&str],
        stdin_data: Option<&[u8]>,
    ) -> Result<CommandResult> {
        let mut cmd = format!("sh -c {} iam", shell_single_quote(script));
        for p in positional {
            cmd.push(' ');
            cmd.push_str(&shell_single_quote(p));
        }
        let full = self.sudo_wrap(&cmd);
        self.exec_script(&full, stdin_data).await
    }

    async fn read_remote_file(&self, path: &str) -> Result<Option<String>> {
        ensure_safe_abs_path(path)?;
        // Exit 44 marks "not a regular file" (missing) distinctly from real I/O errors.
        let res = self
            .exec_sudo_shell(
                r#"if [ -f "$1" ]; then cat "$1"; else exit 44; fi"#,
                &[path],
            )
            .await?;
        if res.exit_code == 44 {
            return Ok(None);
        }
        if !res.ok() {
            return Err(IamError::Transport(format!(
                "failed to read remote {} (exit {}): {}",
                path,
                res.exit_code,
                res.stderr.trim()
            )));
        }
        Ok(Some(res.stdout))
    }

    async fn write_remote_file(&self, path: &str, content: &str, mode: &str) -> Result<()> {
        ensure_safe_abs_path(path)?;
        if !mode.chars().all(|c| c.is_ascii_digit()) {
            return Err(IamError::Validation(format!("unsafe file mode: {mode}")));
        }
        let script = r#"
umask 077
d=$(dirname -- "$1") || exit 1
mkdir -p "$d" || exit 1
t="$1.iam-tmp.$$"
cat > "$t" || { rm -f "$t"; exit 1; }
chmod "$2" "$t" || { rm -f "$t"; exit 1; }
mv -f "$t" "$1" || { rm -f "$t"; exit 1; }
"#;
        let res = self
            .exec_sudo_shell_stdin(script, &[path, mode], Some(content.as_bytes()))
            .await?;
        if !res.ok() {
            return Err(IamError::Transport(format!(
                "remote atomic write failed for {path} (exit {}): {}",
                res.exit_code,
                res.stderr.trim()
            )));
        }
        Ok(())
    }

    async fn install_remote_sudoers(&self, filename: &str, content: &str) -> Result<()> {
        ensure_managed_sudoers_filename(filename)?;
        let final_path = format!("/etc/sudoers.d/{filename}");
        let tmp_path = format!("/etc/sudoers.d/.{filename}.iam-tmp");
        // Ensure directory exists before writing temp file in it.
        self.exec_sudo_shell(r#"mkdir -p /etc/sudoers.d || exit 1"#, &[])
            .await?;
        // Positional params $1=final, $2=tmp. Trap removes temp file on any failure/exit.
        let script = r#"
umask 077
trap 'rm -f "$2"' 0 1 2 15
cat > "$2" || exit 1
chmod 0440 "$2" || exit 1
visudo -cf "$2" || exit 1
mv -f "$2" "$1" || exit 1
trap - 0 1 2 15
"#;
        let res = self
            .exec_sudo_shell_stdin(script, &[&final_path, &tmp_path], Some(content.as_bytes()))
            .await?;
        if !res.ok() {
            return Err(IamError::Validation(format!(
                "sudoers validation/install failed for {filename} (exit {}): {} {}",
                res.exit_code,
                res.stderr.trim(),
                res.stdout.trim()
            )));
        }
        Ok(())
    }

    async fn remove_remote_sudoers(&self, target_path: &str) -> Result<()> {
        let fname = target_path.strip_prefix("/etc/sudoers.d/").ok_or_else(|| {
            IamError::Validation(format!(
                "refusing sudoers removal outside /etc/sudoers.d: {target_path}"
            ))
        })?;
        ensure_managed_sudoers_filename(fname)?;
        let res = self
            .exec_sudo_shell(r#"rm -f -- "$1" || exit 1"#, &[target_path])
            .await?;
        if !res.ok() {
            return Err(IamError::Transport(format!(
                "failed to remove {}: {}",
                target_path,
                res.stderr.trim()
            )));
        }
        Ok(())
    }

    async fn ensure_remote_group(&self, group: &GroupSpec) -> Result<()> {
        validate_group(group)?;
        ensure_safe_name_token(&group.name)?;
        let getent = self
            .exec_sudo_args("getent", &["group", &group.name])
            .await?;
        if !getent.ok() {
            let gid_s;
            let mut args: Vec<&str> = Vec::new();
            if let Some(gid) = group.gid {
                gid_s = gid.to_string();
                args.push("-g");
                args.push(&gid_s);
            }
            args.push(&group.name);
            self.exec_sudo_args_ok("groupadd", &args).await?;
        } else if let Some(gid) = group.gid {
            let current_gid = getent
                .stdout
                .lines()
                .next()
                .and_then(|l| l.split(':').nth(2))
                .and_then(|s| s.parse::<u32>().ok());
            if current_gid != Some(gid) {
                let gid_s = gid.to_string();
                self.exec_sudo_args_ok("groupmod", &["-g", &gid_s, &group.name])
                    .await?;
            }
        }
        Ok(())
    }

    async fn ensure_remote_user(&self, user: &UserSpec) -> Result<()> {
        validate_user(user)?;
        ensure_safe_name_token(&user.name)?;
        ensure_safe_abs_path(&user.shell)?;
        let exists = self
            .exec_sudo_args("getent", &["passwd", &user.name])
            .await?
            .ok();
        let uid_s = user.uid.map(|u| u.to_string());

        if !exists {
            let mut args: Vec<&str> = vec!["-m", "-s", &user.shell];
            if let Some(u) = &uid_s {
                args.push("-u");
                args.push(u);
            }
            if let Some(pg) = &user.primary_group {
                ensure_safe_name_token(pg)?;
                args.push("-g");
                args.push(pg);
            }
            if let Some(gecos) = &user.gecos {
                args.push("-c");
                args.push(gecos);
            }
            args.push(&user.name);
            self.exec_sudo_args_ok("useradd", &args).await?;
        } else {
            let mut args: Vec<&str> = vec!["-s", &user.shell];
            if let Some(u) = &uid_s {
                args.push("-u");
                args.push(u);
            }
            if let Some(pg) = &user.primary_group {
                ensure_safe_name_token(pg)?;
                args.push("-g");
                args.push(pg);
            }
            if let Some(gecos) = &user.gecos {
                args.push("-c");
                args.push(gecos);
            }
            args.push(&user.name);
            self.exec_sudo_args_ok("usermod", &args).await?;
        }

        for g in &user.groups {
            ensure_safe_name_token(g)?;
        }
        let groups = user.groups.join(",");
        self.exec_sudo_args_ok("usermod", &["-G", &groups, &user.name])
            .await?;
        Ok(())
    }

    async fn set_remote_group_members(&self, group: &GroupSpec, members: &[String]) -> Result<()> {
        ensure_safe_name_token(&group.name)?;
        for m in members {
            ensure_safe_name_token(m)?;
        }
        let list = members.join(",");
        self.exec_sudo_args_ok("gpasswd", &["-M", &list, &group.name])
            .await?;
        Ok(())
    }

    async fn write_remote_authorized_keys(&self, user: &str, keys: &[String]) -> Result<()> {
        ensure_safe_name_token(user)?;
        let getent = self.exec_sudo_args("getent", &["passwd", user]).await?;
        let home = getent
            .stdout
            .lines()
            .next()
            .and_then(|l| l.split(':').nth(5))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("/home/{user}"));
        ensure_safe_abs_path(&home)?;
        let ssh_dir = format!("{}/.ssh", home.trim_end_matches('/'));
        let auth_path = format!("{ssh_dir}/authorized_keys");
        let mut content = String::new();
        content.push_str("# Managed by policyd-iam. DO NOT EDIT MANUALLY.\n");
        for k in keys {
            content.push_str(k.trim());
            content.push('\n');
        }
        let prep = self
            .exec_sudo_shell(
                r#"mkdir -p "$1" || exit 1; chmod 0700 "$1" || exit 1; chown "$2:" "$1" || exit 1"#,
                &[&ssh_dir, user],
            )
            .await?;
        if !prep.ok() {
            return Err(IamError::Transport(format!(
                "failed to prepare {}: {}",
                ssh_dir,
                prep.stderr.trim()
            )));
        }
        self.write_remote_file(&auth_path, &content, "0600").await?;
        let own = self
            .exec_sudo_shell(r#"chown "$2:" "$1" || exit 1"#, &[&auth_path, user])
            .await?;
        if !own.ok() {
            return Err(IamError::Transport(format!(
                "failed to chown {}: {}",
                auth_path,
                own.stderr.trim()
            )));
        }
        Ok(())
    }

    async fn apply_remote_acl(&self, acl: &AclSpec) -> Result<()> {
        validate_acl(acl)?;
        ensure_safe_abs_path(&acl.path)?;
        let name = acl
            .user
            .as_deref()
            .or(acl.group.as_deref())
            .unwrap_or_default();
        ensure_safe_name_token(name)?;
        let rule = acl.rule_string();
        let mut args: Vec<&str> = vec!["-m", &rule];
        if acl.recursive {
            args.push("-R");
        }
        args.push("--");
        args.push(&acl.path);
        self.exec_sudo_args_ok("setfacl", &args).await?;
        Ok(())
    }
}

impl SshExecutor {
    pub fn new() -> Self {
        Self::default()
    }

    fn sudo_prefix_for(host: &HostSpec) -> &'static str {
        if host.ssh_user == "root" {
            ""
        } else {
            "sudo -n "
        }
    }

    async fn connect(&self, host: &HostSpec) -> Result<SshSession> {
        let mut config = client::Config::default();
        config.inactivity_timeout = Some(Duration::from_secs(self.command_timeout_secs.max(10)));
        let config = Arc::new(config);
        let handler = ClientHandler {
            policy: self.known_hosts_policy,
            host_address: host.address.clone(),
            port: host.port,
            known_hosts_file: self.known_hosts_file.clone(),
        };
        let addr = format!("{}:{}", host.address, host.port);
        let mut handle = tokio::time::timeout(
            Duration::from_secs(self.connect_timeout_secs),
            client::connect(config, addr.as_str(), handler),
        )
        .await
        .map_err(|_| IamError::Transport(format!("ssh connect timeout to {}", host.name)))?
        .map_err(|e| {
            IamError::Transport(format!(
                "ssh connect failed to {} ({}): {e}",
                host.name, host.address
            ))
        })?;

        let key_pair = self.load_key(host)?;
        let auth = handle
            .authenticate_publickey(
                host.ssh_user.clone(),
                PrivateKeyWithHashAlg::new(Arc::new(key_pair), Some(HashAlg::Sha512)),
            )
            .await
            .map_err(|e| {
                IamError::Transport(format!(
                    "ssh auth failed for {}@{}: {e}",
                    host.ssh_user, host.name
                ))
            })?;
        if !auth.success() {
            return Err(IamError::PermissionDenied(format!(
                "ssh publickey authentication rejected for {}@{}",
                host.ssh_user, host.name
            )));
        }
        Ok(SshSession {
            handle,
            sudo_prefix: Self::sudo_prefix_for(host),
            command_timeout: Duration::from_secs(self.command_timeout_secs.max(1)),
        })
    }

    fn load_key(&self, host: &HostSpec) -> Result<PrivateKey> {
        let path = host.identity_file.as_deref().ok_or_else(|| {
            IamError::Validation(format!(
                "host '{}' requires identity_file for ssh transport",
                host.name
            ))
        })?;
        let key_path = shellexpand_path(path);
        load_secret_key(&key_path, None)
            .map_err(|e| IamError::Transport(format!("failed to load ssh key '{}': {e}", key_path)))
    }

    async fn observe_with_session(&self, host: &HostSpec, s: &SshSession) -> Result<ObservedState> {
        let passwd = s.read_remote_file("/etc/passwd").await?.unwrap_or_default();
        let group = s.read_remote_file("/etc/group").await?.unwrap_or_default();

        let mut sudoers_files = BTreeMap::new();
        let ls = s
            .exec_sudo_shell(
                r#"if [ -d /etc/sudoers.d ]; then ls -1 /etc/sudoers.d; fi"#,
                &[],
            )
            .await?;
        for name in ls
            .stdout
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty())
        {
            if ensure_managed_sudoers_filename(name).is_err() {
                continue;
            }
            let path = format!("/etc/sudoers.d/{name}");
            if let Some(content) = s.read_remote_file(&path).await? {
                sudoers_files.insert(path, content);
            }
        }

        let mut authorized_keys = BTreeMap::new();
        for line in passwd.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() < 7 {
                continue;
            }
            let user = parts[0];
            let home = parts[5];
            if ensure_safe_name_token(user).is_err() || ensure_safe_abs_path(home).is_err() {
                continue;
            }
            let key_path = format!("{}/.ssh/authorized_keys", home.trim_end_matches('/'));
            if let Some(content) = s.read_remote_file(&key_path).await? {
                authorized_keys.insert(user.to_string(), parse_authorized_keys(&content));
            }
        }

        Ok(build_observed_state(
            &host.name,
            &passwd,
            &group,
            sudoers_files,
            authorized_keys,
        ))
    }
}

#[async_trait]
impl HostExecutor for SshExecutor {
    async fn observe(&self, host: &HostSpec) -> Result<ObservedState> {
        let s = self.connect(host).await?;
        self.observe_with_session(host, &s).await
    }

    async fn observe_acls(
        &self,
        host: &HostSpec,
        paths: &[String],
    ) -> Result<BTreeMap<String, Vec<String>>> {
        if paths.is_empty() {
            return Ok(BTreeMap::new());
        }
        for p in paths {
            ensure_safe_abs_path(p)?;
        }
        let s = self.connect(host).await?;
        let mut args: Vec<&str> = vec!["-p", "--"];
        for p in paths {
            args.push(p.as_str());
        }
        let res = s.exec_sudo_args("getfacl", &args).await?;
        // getfacl exits non-zero if any path is missing while still printing existing ACLs to stdout.
        Ok(parse_getfacl_blocks(&res.stdout))
    }

    async fn apply_changes(
        &self,
        host: &HostSpec,
        policy: &Policy,
        desired: &DesiredState,
        plan: &[PlannedChange],
    ) -> Result<Vec<PlannedChange>> {
        // Defense in depth: refuse any plan touching break-glass accounts.
        for change in plan {
            let user_targeted = matches!(
                change.kind,
                ChangeKind::CreateUser
                    | ChangeKind::UpdateUser
                    | ChangeKind::RemoveUser
                    | ChangeKind::UpdateAuthorizedKeys
            );
            if user_targeted && is_break_glass(policy, &change.target) {
                return Err(IamError::LockoutPrevention(format!(
                    "refusing to apply {:?} on break-glass user '{}'",
                    change.kind, change.target
                )));
            }
        }

        let s = self.connect(host).await?;
        let mut applied = Vec::new();

        // 1. Groups
        for change in plan
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::CreateGroup | ChangeKind::UpdateGroup))
        {
            if let Some(group) = desired.groups.get(&change.target) {
                info!(host=%host.name, group=%group.name, "ensuring group");
                s.ensure_remote_group(group).await?;
                applied.push(change.clone());
            }
        }

        // 2. Users
        for change in plan
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::CreateUser | ChangeKind::UpdateUser))
        {
            if let Some(user) = desired.users.get(&change.target) {
                info!(host=%host.name, user=%user.name, "ensuring user");
                s.ensure_remote_user(user).await?;
                applied.push(change.clone());
            }
        }

        // 3. Group member lists (after users exist)
        for change in plan
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::CreateGroup | ChangeKind::UpdateGroup))
        {
            if let Some(group) = desired.groups.get(&change.target) {
                if group.state != UserState::Present {
                    continue;
                }
                let members = desired_group_members(desired, group);
                s.set_remote_group_members(group, &members).await?;
            }
        }

        // 4. Authorized keys
        for change in plan
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::UpdateAuthorizedKeys))
        {
            let keys = desired
                .authorized_keys
                .get(&change.target)
                .cloned()
                .unwrap_or_default();
            info!(host=%host.name, user=%change.target, "updating authorized_keys");
            s.write_remote_authorized_keys(&change.target, &keys)
                .await?;
            applied.push(change.clone());
        }

        // 5. Sudoers updates (temp + visudo -cf + atomic mv)
        for change in plan
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::UpdateSudoers))
        {
            let fname = change
                .target
                .strip_prefix("/etc/sudoers.d/")
                .unwrap_or(&change.target)
                .to_string();
            let content = desired.sudoers.get(&fname).cloned().ok_or_else(|| {
                IamError::Internal(format!("missing desired sudoers content for {fname}"))
            })?;
            info!(host=%host.name, file=%change.target, "installing sudoers");
            s.install_remote_sudoers(&fname, &content).await?;
            applied.push(change.clone());
        }

        // 6. POSIX ACLs
        for change in plan
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::UpdateAcl))
        {
            for acl in policy.acls.iter().filter(|a| a.path == change.target) {
                info!(host = %host.name, path = %acl.path, rule = %acl.rule_string(), "applying ACL");
                s.apply_remote_acl(acl).await?;
            }
            applied.push(change.clone());
        }

        // 7. Explicit removals (managed sudoers, users, groups)
        for change in plan
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::RemoveSudoers))
        {
            info!(host=%host.name, file=%change.target, "removing stale managed sudoers file");
            s.remove_remote_sudoers(&change.target).await?;
            applied.push(change.clone());
        }
        for change in plan
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::RemoveUser))
        {
            ensure_not_break_glass_target(policy, &change.target, "remove")?;
            let user = &change.target;
            ensure_safe_name_token(user)?;
            info!(host=%host.name, user=%user, "removing user (retaining home)");
            let exists = s.exec_sudo_args("getent", &["passwd", user]).await?.ok();
            if exists {
                s.exec_sudo_args_ok("userdel", &[user]).await?;
            }
            applied.push(change.clone());
        }
        for change in plan
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::RemoveGroup))
        {
            let group = &change.target;
            ensure_safe_name_token(group)?;
            info!(host=%host.name, group=%group, "removing group");
            let exists = s.exec_sudo_args("getent", &["group", group]).await?.ok();
            if exists {
                s.exec_sudo_args_ok("groupdel", &[group]).await?;
            }
            applied.push(change.clone());
        }

        Ok(applied)
    }

    async fn test_connection(&self, host: &HostSpec) -> Result<CommandResult> {
        let s = self.connect(host).await?;
        let cmd = s.sudo_wrap("id");
        let uname = s.exec_script("uname -a", None).await?;
        let id = s.exec_script(&cmd, None).await?;
        Ok(CommandResult {
            command: "uname -a; id".into(),
            exit_code: if uname.ok() && id.ok() { 0 } else { 1 },
            stdout: format!("{}{}", uname.stdout, id.stdout),
            stderr: format!("{}{}", uname.stderr, id.stderr),
        })
    }
}

fn shellexpand_path(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
    {
        return format!("{home}/{rest}");
    }
    path.to_string()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use russh::client::Handler;
    use russh::keys::{PublicKeyOrCertificate, parse_public_key_base64};

    const ED_KEY1: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIOE2mVCSc5rjSb4hAB4PO6kdwhKbY2yZgs3rAC+PaX2E";
    const ED_KEY2: &str = "AAAAC3NzaC1lZDI1NTE5AAAAINleN3FwfbTH+iKmJ/6GRd/t7K4KhXLmE76qIvXt5+OL";

    #[tokio::test]
    async fn strict_known_hosts_matches_and_rejects_unknown_or_changed_keys() {
        let dir = tempfile::tempdir().unwrap();
        let kh = dir.path().join("known_hosts");
        std::fs::write(
            &kh,
            format!(
                "example.com ssh-ed25519 {ED_KEY1}\n[example.com]:2222 ssh-ed25519 {ED_KEY1}\n"
            ),
        )
        .unwrap();

        let mut handler = ClientHandler {
            policy: KnownHostsPolicy::Strict,
            host_address: "example.com".into(),
            port: 22,
            known_hosts_file: Some(kh.clone()),
        };
        let k1 = parse_public_key_base64(ED_KEY1).unwrap();
        let k2 = parse_public_key_base64(ED_KEY2).unwrap();

        // Matching host and key -> accepted.
        let pk1 = PublicKeyOrCertificate::PublicKey {
            key: k1.clone(),
            hash_alg: None,
        };
        assert!(handler.check_server_key(&pk1).await.unwrap());

        // Unknown key for known host -> rejected (KeyChanged internally, never accepted).
        let pk2 = PublicKeyOrCertificate::PublicKey {
            key: k2,
            hash_alg: None,
        };
        assert!(!handler.check_server_key(&pk2).await.unwrap());

        // Non-standard port requires [host]:port entry.
        let mut h2222 = ClientHandler {
            policy: KnownHostsPolicy::Strict,
            host_address: "example.com".into(),
            port: 2222,
            known_hosts_file: Some(kh.clone()),
        };
        assert!(h2222.check_server_key(&pk1).await.unwrap());

        let mut h23 = ClientHandler {
            policy: KnownHostsPolicy::Strict,
            host_address: "example.com".into(),
            port: 23,
            known_hosts_file: Some(kh.clone()),
        };
        assert!(!h23.check_server_key(&pk1).await.unwrap());

        // Unknown host -> rejected.
        let mut h_other = ClientHandler {
            policy: KnownHostsPolicy::Strict,
            host_address: "unknown.example".into(),
            port: 22,
            known_hosts_file: Some(kh),
        };
        assert!(!h_other.check_server_key(&pk1).await.unwrap());
    }

    #[test]
    fn sudoers_filenames_checked_strictly() {
        assert!(ensure_managed_sudoers_filename("managed-dev").is_ok());
        assert!(ensure_managed_sudoers_filename("managed-a.tmp").is_err());
        assert!(ensure_managed_sudoers_filename("10-sudo").is_err());
    }
}
