use async_trait::async_trait;
use iam_core::diff::{DesiredState, desired_group_members};
use iam_core::error::{IamError, Result};
use iam_core::model::*;
use iam_core::service::HostExecutor;
use iam_core::validation::{
    ensure_not_break_glass_target, is_break_glass, validate_acl, validate_group, validate_user,
};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::process::Command;
use tracing::{debug, info};

use crate::util::{
    build_observed_state, command_result, ensure_managed_sudoers_filename, ensure_safe_abs_path,
    ensure_safe_name_token, parse_authorized_keys, parse_getfacl_blocks,
};

/// Executes against the local machine. Intended for local host management.
/// Privileged mutations require euid 0, root == "/", and dry_run_only == false.
#[derive(Debug, Clone)]
pub struct LocalExecutor {
    pub root: PathBuf,
    pub dry_run_only: bool,
}

impl Default for LocalExecutor {
    fn default() -> Self {
        Self {
            root: PathBuf::from("/"),
            dry_run_only: false,
        }
    }
}

impl LocalExecutor {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            dry_run_only: false,
        }
    }

    pub fn dry_run_only(mut self, yes: bool) -> Self {
        self.dry_run_only = yes;
        self
    }

    fn p(&self, rel: &str) -> PathBuf {
        if self.root == Path::new("/") {
            PathBuf::from(rel)
        } else {
            self.root.join(rel.trim_start_matches('/'))
        }
    }

    async fn run(&self, program: &str, args: &[&str]) -> Result<CommandResult> {
        let mut cmd = Command::new(program);
        cmd.args(args);
        cmd.stdin(Stdio::null());
        let output = cmd
            .output()
            .await
            .map_err(|e| IamError::Transport(format!("failed to execute {program}: {e}")))?;
        let mut display = program.to_string();
        for a in args {
            display.push(' ');
            display.push_str(a);
        }
        Ok(command_result(display, output))
    }

    fn ensure_mutation_allowed(&self) -> Result<()> {
        if self.dry_run_only {
            return Err(IamError::PermissionDenied(
                "executor is configured as dry-run-only".into(),
            ));
        }
        if self.root != Path::new("/") {
            return Err(IamError::PermissionDenied(
                "local apply with a non-/ root prefix is not supported (refusing mixed chroot/host mutations); use dry-run"
                    .into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // /proc/self is owned by the process's effective uid on Linux.
            let euid = std::fs::metadata("/proc/self")
                .map(|m| m.uid())
                .unwrap_or(u32::MAX);
            if euid != 0 {
                return Err(IamError::PermissionDenied(format!(
                    "local apply requires root privileges (current euid={euid}); re-run with sudo or use --dry-run"
                )));
            }
        }
        Ok(())
    }

    async fn read_optional(&self, path: &Path) -> Result<Option<String>> {
        match tokio::fs::read_to_string(path).await {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(IamError::Io(format!(
                "failed to read {}: {e}",
                path.display()
            ))),
        }
    }

    async fn write_atomic(&self, path: &Path, content: &str, mode: u32) -> Result<()> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| IamError::Io(format!("failed to create {}: {e}", parent.display())))?;
        }
        let tmp = path.with_extension("policyd-iam.tmp");
        tokio::fs::write(&tmp, content)
            .await
            .map_err(|e| IamError::Io(format!("failed to write {}: {e}", tmp.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(mode);
            tokio::fs::set_permissions(&tmp, perms)
                .await
                .map_err(|e| IamError::Io(format!("failed to chmod {}: {e}", tmp.display())))?;
        }
        tokio::fs::rename(&tmp, path).await.map_err(|e| {
            IamError::Io(format!(
                "failed to atomically rename {} -> {}: {e}",
                tmp.display(),
                path.display()
            ))
        })?;
        Ok(())
    }

    async fn ensure_user(&self, user: &UserSpec) -> Result<()> {
        validate_user(user)?;
        ensure_safe_name_token(&user.name)?;
        ensure_safe_abs_path(&user.shell)?;
        let exists = self.run("getent", &["passwd", &user.name]).await?.ok();

        if !exists {
            let mut args: Vec<String> = vec!["-m".into(), "-s".into(), user.shell.clone()];
            if let Some(uid) = user.uid {
                args.push("-u".into());
                args.push(uid.to_string());
            }
            if let Some(pg) = &user.primary_group {
                ensure_safe_name_token(pg)?;
                args.push("-g".into());
                args.push(pg.clone());
            }
            if let Some(gecos) = &user.gecos {
                args.push("-c".into());
                args.push(gecos.clone());
            }
            args.push(user.name.clone());
            let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            let res = self.run("useradd", &arg_refs).await?;
            if !res.ok() {
                return Err(IamError::Transport(format!(
                    "useradd {} failed: {}",
                    user.name,
                    res.stderr.trim()
                )));
            }
        } else {
            let mut args: Vec<String> = vec!["-s".into(), user.shell.clone()];
            if let Some(uid) = user.uid {
                args.push("-u".into());
                args.push(uid.to_string());
            }
            if let Some(pg) = &user.primary_group {
                ensure_safe_name_token(pg)?;
                args.push("-g".into());
                args.push(pg.clone());
            }
            if let Some(gecos) = &user.gecos {
                args.push("-c".into());
                args.push(gecos.clone());
            }
            args.push(user.name.clone());
            let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            let res = self.run("usermod", &arg_refs).await?;
            if !res.ok() {
                return Err(IamError::Transport(format!(
                    "usermod {} failed: {}",
                    user.name,
                    res.stderr.trim()
                )));
            }
        }

        // Set exact supplemental group list (converges removals as well as additions).
        // Note: desired users from resolve_desired already include group.members and role.groups.
        for g in &user.groups {
            ensure_safe_name_token(g)?;
        }
        let groups = user.groups.join(",");
        let res = self.run("usermod", &["-G", &groups, &user.name]).await?;
        if !res.ok() {
            return Err(IamError::Transport(format!(
                "usermod -G {} {} failed: {}",
                groups,
                user.name,
                res.stderr.trim()
            )));
        }
        Ok(())
    }

    async fn ensure_group(&self, group: &GroupSpec) -> Result<()> {
        validate_group(group)?;
        ensure_safe_name_token(&group.name)?;
        let getent = self.run("getent", &["group", &group.name]).await?;
        if !getent.ok() {
            let mut args: Vec<String> = Vec::new();
            if let Some(gid) = group.gid {
                args.push("-g".into());
                args.push(gid.to_string());
            }
            args.push(group.name.clone());
            let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            let res = self.run("groupadd", &arg_refs).await?;
            if !res.ok() {
                return Err(IamError::Transport(format!(
                    "groupadd {} failed: {}",
                    group.name,
                    res.stderr.trim()
                )));
            }
        } else if let Some(gid) = group.gid {
            let current_gid = getent
                .stdout
                .lines()
                .next()
                .and_then(|l| l.split(':').nth(2))
                .and_then(|s| s.parse::<u32>().ok());
            if current_gid != Some(gid) {
                let gid_s = gid.to_string();
                let res = self.run("groupmod", &["-g", &gid_s, &group.name]).await?;
                if !res.ok() {
                    return Err(IamError::Transport(format!(
                        "groupmod {} failed: {}",
                        group.name,
                        res.stderr.trim()
                    )));
                }
            }
        }
        Ok(())
    }

    async fn set_group_members(&self, group: &GroupSpec, members: &[String]) -> Result<()> {
        ensure_safe_name_token(&group.name)?;
        for m in members {
            ensure_safe_name_token(m)?;
        }
        let list = members.join(",");
        let res = self.run("gpasswd", &["-M", &list, &group.name]).await?;
        if !res.ok() {
            return Err(IamError::Transport(format!(
                "gpasswd -M {} {} failed: {}",
                list,
                group.name,
                res.stderr.trim()
            )));
        }
        Ok(())
    }

    async fn remove_user(&self, name: &str) -> Result<()> {
        ensure_safe_name_token(name)?;
        let exists = self.run("getent", &["passwd", name]).await?.ok();
        if !exists {
            return Ok(());
        }
        // Account only; home directory is deliberately retained.
        let res = self.run("userdel", &[name]).await?;
        if !res.ok() {
            return Err(IamError::Transport(format!(
                "userdel {name} failed: {}",
                res.stderr.trim()
            )));
        }
        Ok(())
    }

    async fn remove_group(&self, name: &str) -> Result<()> {
        ensure_safe_name_token(name)?;
        let exists = self.run("getent", &["group", name]).await?.ok();
        if !exists {
            return Ok(());
        }
        let res = self.run("groupdel", &[name]).await?;
        if !res.ok() {
            return Err(IamError::Transport(format!(
                "groupdel {name} failed: {}",
                res.stderr.trim()
            )));
        }
        Ok(())
    }

    async fn install_sudoers(&self, filename: &str, content: &str) -> Result<()> {
        ensure_managed_sudoers_filename(filename)?;
        let sudoers_dir = self.p("/etc/sudoers.d");
        let target = sudoers_dir.join(filename);
        let tmp = sudoers_dir.join(format!(".{filename}.policyd-iam.tmp"));
        tokio::fs::create_dir_all(&sudoers_dir).await.map_err(|e| {
            IamError::Io(format!("failed to create {}: {e}", sudoers_dir.display()))
        })?;
        tokio::fs::write(&tmp, content)
            .await
            .map_err(|e| IamError::Io(format!("failed to write {}: {e}", tmp.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o440))
                .await
                .map_err(|e| IamError::Io(format!("failed to chmod {}: {e}", tmp.display())))?;
        }
        let tmp_s = tmp.display().to_string();
        let check = self.run("visudo", &["-cf", &tmp_s]).await?;
        if !check.ok() {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(IamError::Validation(format!(
                "visudo validation failed for {filename}: {} {}",
                check.stderr.trim(),
                check.stdout.trim()
            )));
        }
        // Atomic rename within the same directory; never overwrite sudoers non-atomically.
        tokio::fs::rename(&tmp, &target).await.map_err(|e| {
            IamError::Io(format!(
                "failed to install sudoers {}: {e}",
                target.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tokio::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o440))
                .await
                .map_err(|e| IamError::Io(format!("failed to chmod {}: {e}", target.display())))?;
        }
        Ok(())
    }

    async fn remove_sudoers(&self, target_path: &str) -> Result<()> {
        let fname = target_path.strip_prefix("/etc/sudoers.d/").ok_or_else(|| {
            IamError::Validation(format!(
                "refusing sudoers removal outside /etc/sudoers.d: {target_path}"
            ))
        })?;
        ensure_managed_sudoers_filename(fname)?;
        let path = self.p(target_path);
        match tokio::fs::remove_file(&path).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(IamError::Io(format!(
                "failed to remove {}: {e}",
                path.display()
            ))),
        }
    }

    async fn write_authorized_keys(&self, user: &str, keys: &[String]) -> Result<()> {
        ensure_safe_name_token(user)?;
        let passwd = self
            .read_optional(&self.p("/etc/passwd"))
            .await?
            .unwrap_or_default();
        let home = passwd
            .lines()
            .find_map(|l| {
                let p: Vec<&str> = l.split(':').collect();
                if p.len() >= 7 && p[0] == user {
                    Some(p[5].to_string())
                } else {
                    None
                }
            })
            .unwrap_or_else(|| format!("/home/{user}"));
        ensure_safe_abs_path(&home)?;
        let full_home = self.p(&home);
        let ssh_dir = full_home.join(".ssh");
        let auth_keys = ssh_dir.join("authorized_keys");
        let mut content = String::new();
        content.push_str("# Managed by policyd-iam. DO NOT EDIT MANUALLY.\n");
        for k in keys {
            content.push_str(k.trim());
            content.push('\n');
        }

        let ssh_dir_s = ssh_dir.display().to_string();
        let auth_s = auth_keys.display().to_string();
        let owner_group = format!("{user}:");
        let res = self
            .run(
                "install",
                &["-d", "-m", "0700", "-o", user, "-g", user, &ssh_dir_s],
            )
            .await?;
        if !res.ok() {
            tokio::fs::create_dir_all(&ssh_dir).await.map_err(|e| {
                IamError::Io(format!("failed to create {}: {e}", ssh_dir.display()))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                tokio::fs::set_permissions(&ssh_dir, std::fs::Permissions::from_mode(0o700))
                    .await
                    .map_err(|e| {
                        IamError::Io(format!("failed to chmod {}: {e}", ssh_dir.display()))
                    })?;
            }
        }
        self.write_atomic(&auth_keys, &content, 0o600).await?;
        let _ = self.run("chown", &[&owner_group, &ssh_dir_s]).await;
        let ch = self.run("chown", &[&owner_group, &auth_s]).await?;
        if !ch.ok() {
            return Err(IamError::Transport(format!(
                "chown {owner_group} {auth_s} failed: {}",
                ch.stderr.trim()
            )));
        }
        Ok(())
    }

    async fn apply_acl_rules(&self, path_prefix_target: &str, acl: &AclSpec) -> Result<()> {
        validate_acl(acl)?;
        ensure_safe_abs_path(&acl.path)?;
        let rule = acl.rule_string();
        let full_path = self.p(path_prefix_target);
        let full_s = full_path.display().to_string();
        let mut args: Vec<&str> = vec!["-m", &rule];
        if acl.recursive {
            args.push("-R");
        }
        args.push("--");
        args.push(&full_s);
        let res = self.run("setfacl", &args).await?;
        if !res.ok() {
            return Err(IamError::Transport(format!(
                "setfacl -m {rule} {} failed: {}",
                acl.path,
                res.stderr.trim()
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl HostExecutor for LocalExecutor {
    async fn observe(&self, host: &HostSpec) -> Result<ObservedState> {
        let passwd = self
            .read_optional(&self.p("/etc/passwd"))
            .await?
            .unwrap_or_default();
        let group = self
            .read_optional(&self.p("/etc/group"))
            .await?
            .unwrap_or_default();

        let mut sudoers_files = BTreeMap::new();
        let sudoers_dir = self.p("/etc/sudoers.d");
        if let Ok(mut rd) = tokio::fs::read_dir(&sudoers_dir).await {
            while let Ok(Some(entry)) = rd.next_entry().await {
                let name = entry.file_name().to_string_lossy().to_string();
                if ensure_managed_sudoers_filename(&name).is_err() {
                    continue;
                }
                let path = entry.path();
                if let Ok(ft) = entry.file_type().await
                    && ft.is_file()
                    && let Ok(content) = tokio::fs::read_to_string(&path).await
                {
                    sudoers_files.insert(format!("/etc/sudoers.d/{name}"), content);
                }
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
            let key_path = self.p(home).join(".ssh/authorized_keys");
            match tokio::fs::read_to_string(&key_path).await {
                Ok(content) => {
                    authorized_keys.insert(user.to_string(), parse_authorized_keys(&content));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    // Unprivileged observation (e.g. non-root diff/dry-run) cannot read every user's
                    // ~/.ssh (notably /root/.ssh). Treat unreadable key files as unknown/unset rather
                    // than aborting observation of the whole host; real applies require euid 0.
                    debug!(
                        user = user,
                        path = %key_path.display(),
                        "skipping unreadable authorized_keys during observation"
                    );
                }
                Err(e) => {
                    return Err(IamError::Io(format!(
                        "failed to read {}: {e}",
                        key_path.display()
                    )));
                }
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

    async fn observe_acls(
        &self,
        _host: &HostSpec,
        paths: &[String],
    ) -> Result<BTreeMap<String, Vec<String>>> {
        if paths.is_empty() {
            return Ok(BTreeMap::new());
        }
        let mut full_to_orig: HashMap<String, String> = HashMap::new();
        let mut args: Vec<String> = vec!["-p".into(), "--".into()];
        for p in paths {
            ensure_safe_abs_path(p)?;
            let full = self.p(p).display().to_string();
            full_to_orig.insert(full.clone(), p.clone());
            args.push(full);
        }
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let res = self.run("getfacl", &arg_refs).await?;
        // getfacl exits non-zero if any path is missing, while still emitting ACLs for existing paths.
        let parsed = parse_getfacl_blocks(&res.stdout);
        let mut out = BTreeMap::new();
        for (full, rules) in parsed {
            if let Some(orig) = full_to_orig.get(&full) {
                out.insert(orig.clone(), rules);
            }
        }
        Ok(out)
    }

    async fn apply_changes(
        &self,
        host: &HostSpec,
        policy: &Policy,
        desired: &DesiredState,
        plan: &[PlannedChange],
    ) -> Result<Vec<PlannedChange>> {
        self.ensure_mutation_allowed()?;

        // Defense in depth: refuse any plan that attempts to touch a break-glass account,
        // even if a caller bypassed PolicyService's plan filtering.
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

        let mut applied = Vec::new();

        // 1. Groups first so user primary/supplemental groups exist.
        for change in plan
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::CreateGroup | ChangeKind::UpdateGroup))
        {
            if let Some(group) = desired.groups.get(&change.target) {
                info!(host=%host.name, group=%group.name, "ensuring group");
                self.ensure_group(group).await?;
                applied.push(change.clone());
            }
        }

        // 2. Users.
        for change in plan
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::CreateUser | ChangeKind::UpdateUser))
        {
            if let Some(user) = desired.users.get(&change.target) {
                info!(host=%host.name, user=%user.name, "ensuring user");
                self.ensure_user(user).await?;
                applied.push(change.clone());
            }
        }

        // 3. Group member lists (after users exist so gpasswd never references missing users).
        for change in plan
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::CreateGroup | ChangeKind::UpdateGroup))
        {
            if let Some(group) = desired.groups.get(&change.target) {
                if group.state != UserState::Present {
                    continue;
                }
                let members = desired_group_members(desired, group);
                self.set_group_members(group, &members).await?;
            }
        }

        // 4. Authorized keys.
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
            self.write_authorized_keys(&change.target, &keys).await?;
            applied.push(change.clone());
        }

        // 5. Sudoers updates (temp file + visudo -cf + atomic mv).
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
            self.install_sudoers(&fname, &content).await?;
            applied.push(change.clone());
        }

        // 6. POSIX ACLs via setfacl (structured args, validated).
        for change in plan
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::UpdateAcl))
        {
            for acl in policy.acls.iter().filter(|a| a.path == change.target) {
                info!(host = %host.name, path = %acl.path, rule = %acl.rule_string(), "applying ACL");
                self.apply_acl_rules(&change.target, acl).await?;
            }
            applied.push(change.clone());
        }

        // 7. Explicit removals: stale managed sudoers, then users, then groups.
        for change in plan
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::RemoveSudoers))
        {
            info!(host=%host.name, file=%change.target, "removing stale managed sudoers file");
            self.remove_sudoers(&change.target).await?;
            applied.push(change.clone());
        }
        for change in plan
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::RemoveUser))
        {
            ensure_not_break_glass_target(policy, &change.target, "remove")?;
            info!(host=%host.name, user=%change.target, "removing user");
            self.remove_user(&change.target).await?;
            applied.push(change.clone());
        }
        for change in plan
            .iter()
            .filter(|c| matches!(c.kind, ChangeKind::RemoveGroup))
        {
            info!(host=%host.name, group=%change.target, "removing group");
            self.remove_group(&change.target).await?;
            applied.push(change.clone());
        }

        Ok(applied)
    }

    async fn test_connection(&self, host: &HostSpec) -> Result<CommandResult> {
        let uname = self.run("uname", &["-a"]).await?;
        let id = self.run("id", &[]).await?;
        let ok = uname.ok() && id.ok();
        Ok(CommandResult {
            command: "uname -a && id".into(),
            exit_code: if ok { 0 } else { 1 },
            stdout: format!(
                "local executor target={} ({})\n{}{}",
                host.name, host.address, uname.stdout, id.stdout
            ),
            stderr: format!("{}{}", uname.stderr, id.stderr),
        })
    }
}
