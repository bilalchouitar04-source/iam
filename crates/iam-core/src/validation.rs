use crate::error::{IamError, Result};
use crate::model::*;
use regex::Regex;
use std::collections::{BTreeSet, HashSet};

fn compile_re(pattern: &str) -> Option<Regex> {
    Regex::new(pattern).ok()
}

fn username_re() -> Option<Regex> {
    compile_re(r"^[a-z_][a-z0-9_-]{0,31}$")
}
fn group_re() -> Option<Regex> {
    compile_re(r"^[a-z_][a-z0-9_-]{0,31}$")
}
fn shell_re() -> Option<Regex> {
    compile_re(r"^(/[A-Za-z0-9._+-]+)+$")
}
fn host_re() -> Option<Regex> {
    compile_re(r"^[A-Za-z0-9._-]{1,253}$")
}
fn abs_path_re() -> Option<Regex> {
    compile_re(r"^(/[A-Za-z0-9._@%+\-]+)+$")
}
fn role_re() -> Option<Regex> {
    compile_re(r"^[a-zA-Z][a-zA-Z0-9_-]{0,63}$")
}
fn key_name_re() -> Option<Regex> {
    compile_re(r"^[A-Za-z0-9._-]{1,64}$")
}
fn b64_re() -> Option<Regex> {
    compile_re(r"^[A-Za-z0-9+/=]+$")
}
fn acl_perm_re() -> Option<Regex> {
    compile_re(r"^[r-][w-][x-]$")
}
fn acl_path_re() -> Option<Regex> {
    compile_re(r"^(/[A-Za-z0-9._@%+\-]+)+$")
}
fn runas_re() -> Option<Regex> {
    compile_re(r"^[a-z_][a-z0-9_-]{0,31}$")
}

fn matches(re: Option<Regex>, value: &str) -> bool {
    re.map(|r| r.is_match(value)).unwrap_or(false)
}

pub fn validate_policy(policy: &Policy) -> Result<()> {
    if policy.meta.name.trim().is_empty() {
        return Err(IamError::Validation("policy.meta.name is required".into()));
    }
    if policy.meta.version.trim().is_empty() {
        return Err(IamError::Validation(
            "policy.meta.version is required".into(),
        ));
    }

    let mut group_names: HashSet<String> = HashSet::new();
    let mut gids: HashSet<u32> = HashSet::new();
    for g in &policy.groups {
        validate_group(g)?;
        if !group_names.insert(g.name.clone()) {
            return Err(IamError::Validation(format!("duplicate group: {}", g.name)));
        }
        if let Some(gid) = g.gid {
            validate_gid(gid, &g.name)?;
            if !gids.insert(gid) {
                return Err(IamError::Validation(format!("duplicate gid: {gid}")));
            }
        }
    }

    let mut user_names: HashSet<String> = HashSet::new();
    let mut uids: HashSet<u32> = HashSet::new();
    for u in &policy.users {
        validate_user(u)?;
        if !user_names.insert(u.name.clone()) {
            return Err(IamError::Validation(format!("duplicate user: {}", u.name)));
        }
        if let Some(uid) = u.uid {
            validate_uid(uid, &u.name)?;
            if !uids.insert(uid) {
                return Err(IamError::Validation(format!("duplicate uid: {uid}")));
            }
        }
        if let Some(pg) = &u.primary_group
            && !group_names.contains(pg)
        {
            return Err(IamError::Validation(format!(
                "user {} references unknown primary_group {}",
                u.name, pg
            )));
        }
        for g in &u.groups {
            if !group_names.contains(g) {
                return Err(IamError::Validation(format!(
                    "user {} references unknown group {}",
                    u.name, g
                )));
            }
        }
    }

    let mut role_names: HashSet<String> = HashSet::new();
    for r in &policy.roles {
        validate_role(r, &group_names)?;
        if !role_names.insert(r.name.clone()) {
            return Err(IamError::Validation(format!("duplicate role: {}", r.name)));
        }
    }

    for (user, roles) in &policy.assignments {
        if !user_names.contains(user) {
            return Err(IamError::Validation(format!(
                "assignment references unknown user: {user}"
            )));
        }
        for role in roles {
            if !role_names.contains(role) {
                return Err(IamError::Validation(format!(
                    "assignment for {user} references unknown role: {role}"
                )));
            }
        }
    }

    let mut host_names: HashSet<String> = HashSet::new();
    let mut host_addrs: HashSet<String> = HashSet::new();
    for h in &policy.hosts {
        validate_host(h)?;
        if !host_names.insert(h.name.clone()) {
            return Err(IamError::Validation(format!(
                "duplicate host name: {}",
                h.name
            )));
        }
        let addr_key = format!("{}:{}:{}", h.address, h.port, h.ssh_user);
        if !host_addrs.insert(addr_key.clone()) {
            return Err(IamError::Validation(format!(
                "duplicate host endpoint: {addr_key}"
            )));
        }
    }

    // break-glass users must exist and be present.
    let break_glass: BTreeSet<String> = policy.break_glass_users.iter().cloned().collect();
    for bg in &break_glass {
        let Some(user) = policy.users.iter().find(|u| &u.name == bg) else {
            return Err(IamError::LockoutPrevention(format!(
                "break_glass_user '{bg}' is not defined in users"
            )));
        };
        if user.state != UserState::Present {
            return Err(IamError::LockoutPrevention(format!(
                "break_glass_user '{bg}' must be present"
            )));
        }
    }
    // Any user marked break_glass must also be listed in policy.break_glass_users for explicitness.
    for u in &policy.users {
        if u.break_glass && !break_glass.contains(&u.name) {
            return Err(IamError::LockoutPrevention(format!(
                "user '{}' has break_glass=true but is missing from break_glass_users list",
                u.name
            )));
        }
    }

    // Ensure group members reference known users (when present).
    for g in &policy.groups {
        for m in &g.members {
            if !user_names.contains(m) {
                return Err(IamError::Validation(format!(
                    "group {} references unknown member {}",
                    g.name, m
                )));
            }
            if g.state == UserState::Present
                && policy
                    .users
                    .iter()
                    .any(|u| &u.name == m && u.state == UserState::Absent)
            {
                return Err(IamError::Validation(format!(
                    "group {} lists member '{}' who is marked absent",
                    g.name, m
                )));
            }
        }
    }

    for acl in &policy.acls {
        validate_acl(acl)?;
    }

    Ok(())
}

pub fn validate_acl(acl: &AclSpec) -> Result<()> {
    if !matches(acl_path_re(), &acl.path) || acl.path.split('/').any(|seg| seg == "..") {
        return Err(IamError::Validation(format!(
            "invalid ACL path '{}': must be an absolute clean path",
            acl.path
        )));
    }
    if acl.recursive {
        const CRITICAL: &[&str] = &[
            "/", "/bin", "/sbin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root",
            "/run", "/sys", "/usr", "/var",
        ];
        let norm = acl.path.trim_end_matches('/');
        let norm = if norm.is_empty() { "/" } else { norm };
        if CRITICAL.contains(&norm) {
            return Err(IamError::Validation(format!(
                "recursive ACL on critical system path '{}' is forbidden",
                acl.path
            )));
        }
    }
    if acl.user.is_some() == acl.group.is_some() {
        return Err(IamError::Validation(format!(
            "ACL for '{}' must specify exactly one of user or group",
            acl.path
        )));
    }
    if let Some(u) = &acl.user {
        validate_username(u)?;
        if u == "root" {
            return Err(IamError::Validation(
                "ACL entries for root are not managed by policy".into(),
            ));
        }
    }
    if let Some(g) = &acl.group {
        validate_group_name(g)?;
        if g == "root" {
            return Err(IamError::Validation(
                "ACL entries for group root are not managed by policy".into(),
            ));
        }
    }
    if !matches(acl_perm_re(), &acl.perms) {
        return Err(IamError::Validation(format!(
            "ACL perms '{}' must be 3 characters of [r-][w-][x-] (e.g. rwx, r--, -w-)",
            acl.perms
        )));
    }
    Ok(())
}

pub fn ensure_break_glass_not_modified(policy: &Policy, username: &str) -> Result<()> {
    ensure_not_break_glass_target(policy, username, "modify")
}

pub fn is_break_glass(policy: &Policy, username: &str) -> bool {
    policy.break_glass_users.iter().any(|u| u == username)
        || policy
            .users
            .iter()
            .any(|u| u.name == username && u.break_glass)
}

pub fn validate_user(user: &UserSpec) -> Result<()> {
    validate_username(&user.name)?;
    if user.name == "root" {
        return Err(IamError::Validation(
            "refusing to manage 'root' as a policy user (reserved superuser)".into(),
        ));
    }
    if let Some(uid) = user.uid {
        validate_uid(uid, &user.name)?;
    }
    validate_shell(&user.shell)?;
    if let Some(pg) = &user.primary_group {
        validate_group_name(pg)?;
    }
    for g in &user.groups {
        validate_group_name(g)?;
    }
    if let Some(gecos) = &user.gecos {
        validate_gecos(gecos)?;
    }
    let mut key_names: HashSet<String> = HashSet::new();
    for k in &user.ssh_keys {
        validate_ssh_key(k)?;
        if !key_names.insert(k.name.clone()) {
            return Err(IamError::Validation(format!(
                "duplicate ssh key name '{}' for user '{}'",
                k.name, user.name
            )));
        }
    }
    Ok(())
}

pub fn validate_group(group: &GroupSpec) -> Result<()> {
    validate_group_name(&group.name)?;
    if group.name == "root" {
        return Err(IamError::Validation(
            "refusing to manage group 'root' via policy".into(),
        ));
    }
    if let Some(gid) = group.gid {
        validate_gid(gid, &group.name)?;
    }
    let mut seen: HashSet<String> = HashSet::new();
    for m in &group.members {
        validate_username(m)?;
        if !seen.insert(m.clone()) {
            return Err(IamError::Validation(format!(
                "duplicate member '{}' in group '{}'",
                m, group.name
            )));
        }
    }
    Ok(())
}

pub fn validate_role(role: &RoleSpec, known_groups: &HashSet<String>) -> Result<()> {
    validate_role_name(&role.name)?;
    for g in &role.groups {
        validate_group_name(g)?;
        if !known_groups.contains(g) {
            return Err(IamError::Validation(format!(
                "role {} references unknown group {}",
                role.name, g
            )));
        }
    }
    validate_sudo(&role.sudo, &role.name)?;
    Ok(())
}

pub fn validate_host(host: &HostSpec) -> Result<()> {
    if !matches(host_re(), &host.name) {
        return Err(IamError::Validation(format!(
            "invalid host name '{}'",
            host.name
        )));
    }
    let addr_ok = !host.address.is_empty()
        && host.address.len() <= 253
        && !host.address.starts_with('-')
        && host
            .address
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'));
    if !addr_ok {
        return Err(IamError::Validation(format!(
            "invalid host address '{}' for '{}': only hostnames, IPv4/IPv6 addresses are allowed",
            host.address, host.name
        )));
    }
    if host.port == 0 {
        return Err(IamError::Validation(format!(
            "invalid port for '{}'",
            host.name
        )));
    }
    validate_username(&host.ssh_user)?;
    if let Some(id) = &host.identity_file
        && (id.trim().is_empty() || id.contains('\n') || id.contains('\r'))
    {
        return Err(IamError::Validation(format!(
            "invalid identity_file for host '{}'",
            host.name
        )));
    }
    Ok(())
}

pub fn validate_username(name: &str) -> Result<()> {
    if !matches(username_re(), name) {
        return Err(IamError::Validation(format!(
            "invalid username '{name}': must match ^[a-z_][a-z0-9_-]{{0,31}}$"
        )));
    }
    Ok(())
}

pub fn validate_group_name(name: &str) -> Result<()> {
    if !matches(group_re(), name) {
        return Err(IamError::Validation(format!(
            "invalid group name '{name}': must match ^[a-z_][a-z0-9_-]{{0,31}}$"
        )));
    }
    Ok(())
}

pub fn validate_role_name(name: &str) -> Result<()> {
    if !matches(role_re(), name) {
        return Err(IamError::Validation(format!("invalid role name '{name}'")));
    }
    Ok(())
}

pub fn validate_shell(shell: &str) -> Result<()> {
    if !matches(shell_re(), shell) {
        return Err(IamError::Validation(format!(
            "invalid shell '{shell}': must be an absolute path"
        )));
    }
    let allowed = [
        "/bin/bash",
        "/usr/bin/bash",
        "/bin/sh",
        "/usr/bin/sh",
        "/usr/bin/zsh",
        "/bin/zsh",
        "/usr/sbin/nologin",
        "/sbin/nologin",
        "/bin/false",
        "/usr/bin/false",
        "/usr/bin/fish",
    ];
    if !allowed.contains(&shell) {
        return Err(IamError::Validation(format!(
            "shell '{shell}' is not in the allowed shell list"
        )));
    }
    Ok(())
}

pub fn validate_uid(uid: u32, owner: &str) -> Result<()> {
    if uid == 0 {
        return Err(IamError::Validation(format!(
            "uid 0 is not allowed for managed user '{owner}'"
        )));
    }
    if uid < 1000 {
        return Err(IamError::Validation(format!(
            "uid {uid} for '{owner}' is below 1000; system UIDs are not managed by policy"
        )));
    }
    Ok(())
}

pub fn validate_gid(gid: u32, owner: &str) -> Result<()> {
    if gid == 0 {
        return Err(IamError::Validation(format!(
            "gid 0 is not allowed for managed group '{owner}'"
        )));
    }
    if gid < 1000 {
        return Err(IamError::Validation(format!(
            "gid {gid} for '{owner}' is below 1000; system GIDs are not managed by policy"
        )));
    }
    Ok(())
}

pub fn validate_gecos(gecos: &str) -> Result<()> {
    if gecos.contains(':') || gecos.contains('\n') || gecos.contains('\r') {
        return Err(IamError::Validation(
            "gecos must not contain ':' or newlines".into(),
        ));
    }
    if gecos.len() > 128 {
        return Err(IamError::Validation("gecos too long".into()));
    }
    Ok(())
}

pub fn validate_ssh_key(key: &SshKey) -> Result<()> {
    if key.name.trim().is_empty() || !matches(key_name_re(), &key.name) {
        return Err(IamError::Validation(format!(
            "invalid ssh key name '{}'",
            key.name
        )));
    }
    let line = key.public_key.trim();
    if line.contains('\n') || line.contains('\r') {
        return Err(IamError::Validation(
            "ssh public key must be a single line".into(),
        ));
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(IamError::Validation(
            "ssh public key must contain type and base64 payload".into(),
        ));
    }
    let key_type = parts[0];
    let allowed = ["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"];
    if !allowed.contains(&key_type) {
        return Err(IamError::Validation(format!(
            "ssh key type '{key_type}' is not allowed (allowlist: ssh-ed25519, ecdsa-sha2-nistp256, rsa-sha2-512; weak ssh-rsa/SHA-1 rejected)"
        )));
    }
    // Ensure declared KeyType matches the public key prefix exactly.
    let expected = key.key_type.as_authorized_prefix();
    if key_type != expected {
        return Err(IamError::Validation(format!(
            "ssh key type prefix '{key_type}' does not match declared key_type prefix '{expected}'"
        )));
    }
    let b64 = parts[1];
    if b64.len() < 20 || !matches(b64_re(), b64) {
        return Err(IamError::Validation(
            "ssh key base64 payload is invalid or too short".into(),
        ));
    }
    let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64)
        .map_err(|e| IamError::Validation(format!("ssh key base64 decode failed: {e}")))?;
    validate_ssh_wire_format(key_type, &raw)?;
    Ok(())
}

fn read_ssh_string<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let len_end = pos
        .checked_add(4)
        .ok_or_else(|| IamError::Validation("ssh key length overflow".into()))?;
    let len_slice = data
        .get(*pos..len_end)
        .ok_or_else(|| IamError::Validation("ssh key blob truncated before field length".into()))?;
    let len = u32::from_be_bytes([len_slice[0], len_slice[1], len_slice[2], len_slice[3]]) as usize;
    *pos = len_end;
    let field_end = pos
        .checked_add(len)
        .ok_or_else(|| IamError::Validation("ssh key field length overflow".into()))?;
    let field = data
        .get(*pos..field_end)
        .ok_or_else(|| IamError::Validation("ssh key blob truncated inside field".into()))?;
    *pos = field_end;
    Ok(field)
}

/// Verifies that the base64 payload is a well-formed SSH wire-format public key for key_type.
fn validate_ssh_wire_format(key_type: &str, raw: &[u8]) -> Result<()> {
    let mut pos = 0usize;
    let alg = read_ssh_string(raw, &mut pos)?;
    let alg_str = std::str::from_utf8(alg).unwrap_or("");
    match key_type {
        "ssh-ed25519" => {
            if alg_str != "ssh-ed25519" {
                return Err(IamError::Validation(format!(
                    "ssh wire key type '{alg_str}' does not match ssh-ed25519"
                )));
            }
            let pk = read_ssh_string(raw, &mut pos)?;
            if pk.len() != 32 {
                return Err(IamError::Validation(format!(
                    "ssh-ed25519 public key must be 32 bytes, got {}",
                    pk.len()
                )));
            }
        }
        "ecdsa-sha2-nistp256" => {
            if alg_str != "ecdsa-sha2-nistp256" {
                return Err(IamError::Validation(format!(
                    "ssh wire key type '{alg_str}' does not match ecdsa-sha2-nistp256"
                )));
            }
            let curve = read_ssh_string(raw, &mut pos)?;
            if curve != b"nistp256" {
                return Err(IamError::Validation(
                    "ecdsa key curve is not nistp256".into(),
                ));
            }
            let point = read_ssh_string(raw, &mut pos)?;
            if point.len() != 65 || point[0] != 0x04 {
                return Err(IamError::Validation(
                    "ecdsa-sha2-nistp256 public point is invalid".into(),
                ));
            }
        }
        "rsa-sha2-512" => {
            // SSH wire format encodes RSA public keys with the string "ssh-rsa".
            if alg_str != "ssh-rsa" {
                return Err(IamError::Validation(format!(
                    "ssh wire key type '{alg_str}' is not an RSA key"
                )));
            }
            let e = read_ssh_string(raw, &mut pos)?;
            let n = read_ssh_string(raw, &mut pos)?;
            if e.is_empty() || n.len() < 128 {
                return Err(IamError::Validation(
                    "RSA public key modulus/exponent is invalid or too small (require >=1024-bit modulus, prefer >=2048)"
                        .into(),
                ));
            }
        }
        _ => {
            return Err(IamError::Validation(format!(
                "unsupported ssh key type '{key_type}'"
            )));
        }
    }
    if pos != raw.len() {
        return Err(IamError::Validation(
            "ssh key blob has trailing bytes after public key fields".into(),
        ));
    }
    Ok(())
}

pub fn validate_sudo(sudo: &SudoSpec, role_name: &str) -> Result<()> {
    match sudo.mode {
        SudoMode::None => {
            if !sudo.allowed_commands.is_empty() {
                return Err(IamError::Validation(format!(
                    "role '{role_name}': allowed_commands must be empty when sudo.mode is none"
                )));
            }
        }
        SudoMode::Limited => {
            if sudo.allowed_commands.is_empty() {
                return Err(IamError::Validation(format!(
                    "role '{role_name}': limited sudo requires at least one allowed command"
                )));
            }
            for cmd in &sudo.allowed_commands {
                if !matches(abs_path_re(), cmd) {
                    return Err(IamError::Validation(format!(
                        "role '{role_name}': sudo command '{cmd}' must be an absolute path"
                    )));
                }
            }
        }
        SudoMode::Full => {
            if !sudo.allowed_commands.is_empty() {
                return Err(IamError::Validation(format!(
                    "role '{role_name}': full sudo must not specify allowed_commands"
                )));
            }
        }
    }
    if !matches(runas_re(), &sudo.runas) {
        return Err(IamError::Validation(format!(
            "role '{role_name}': invalid sudo runas user '{}'",
            sudo.runas
        )));
    }
    Ok(())
}

pub fn ensure_not_break_glass_target(policy: &Policy, username: &str, action: &str) -> Result<()> {
    if policy.break_glass_users.iter().any(|u| u == username) {
        return Err(IamError::LockoutPrevention(format!(
            "refusing to {action} break-glass user '{username}'"
        )));
    }
    if policy
        .users
        .iter()
        .any(|u| u.name == username && u.break_glass)
    {
        return Err(IamError::LockoutPrevention(format!(
            "refusing to {action} break-glass user '{username}'"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn base_policy() -> Policy {
        Policy {
            meta: PolicyMeta {
                name: "demo".into(),
                version: "1".into(),
                description: None,
            },
            break_glass_users: vec!["admin".into()],
            users: vec![UserSpec {
                name: "admin".into(),
                uid: Some(1000),
                primary_group: Some("admins".into()),
                groups: vec!["admins".into()],
                shell: "/bin/bash".into(),
                gecos: None,
                state: UserState::Present,
                ssh_keys: vec![],
                break_glass: true,
                manage_ssh_keys: false,
            }],
            groups: vec![GroupSpec {
                name: "admins".into(),
                gid: Some(1000),
                members: vec!["admin".into()],
                state: UserState::Present,
            }],
            roles: vec![RoleSpec {
                name: "admin".into(),
                groups: vec!["admins".into()],
                sudo: SudoSpec {
                    mode: SudoMode::Full,
                    allowed_commands: vec![],
                    nopasswd: true,
                    runas: "root".into(),
                },
            }],
            hosts: vec![HostSpec {
                name: "local".into(),
                address: "127.0.0.1".into(),
                port: 22,
                ssh_user: "root".into(),
                identity_file: None,
                labels: Default::default(),
            }],
            assignments: BTreeMap::from([("admin".into(), vec!["admin".into()])]),
            acls: Vec::new(),
        }
    }

    #[test]
    fn validates_base_policy() {
        let p = base_policy();
        let r = validate_policy(&p);
        assert!(r.is_ok());
    }

    #[test]
    fn rejects_uid_zero() {
        let mut p = base_policy();
        p.users[0].uid = Some(0);
        let err = validate_policy(&p);
        assert!(err.is_err());
        let msg = err.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(msg.contains("uid 0"));
    }

    #[test]
    fn rejects_bad_username() {
        assert!(validate_username("Bad Name").is_err());
        assert!(validate_username("1abc").is_err());
        assert!(validate_username("alice").is_ok());
    }

    #[test]
    fn rejects_weak_ssh_key() {
        let key = SshKey {
            name: "k1".into(),
            key_type: KeyType::SshEd25519,
            public_key: "ssh-rsa AAAA test".into(),
        };
        assert!(validate_ssh_key(&key).is_err());
    }

    #[test]
    fn rejects_root_user_and_group() {
        let mut p = base_policy();
        p.users[0].name = "root".into();
        p.break_glass_users = vec!["root".into()];
        p.users[0].break_glass = true;
        assert!(validate_policy(&p).is_err());

        let g = GroupSpec {
            name: "root".into(),
            gid: None,
            members: vec![],
            state: UserState::Present,
        };
        assert!(validate_group(&g).is_err());
    }

    #[test]
    fn rejects_ssh_rsa_even_with_declared_rsa_key_type() {
        let key = SshKey {
            name: "weak".into(),
            key_type: KeyType::SshRsaSha2512,
            public_key: "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDExamplePayloadMaterialHere weak"
                .into(),
        };
        assert!(validate_ssh_key(&key).is_err());

        let ok_rsa = SshKey {
            name: "rsa512".into(),
            key_type: KeyType::SshRsaSha2512,
            public_key:
                "rsa-sha2-512 AAAAB3NzaC1yc2EAAAADAQABAAABgQDEUDkq7/9upEVNFtXYRmkpF9OI6E1GODbre4AA5QE4hz9Kk7VoMzIv0dEhJL18Pm7Vt/VgG60gg+LO61Kh/DxVeSqutp5DdTfu2KFk82drJB0owoRIVGoxgKiHPSa4pcH+rjt4NQ9Y350nUB61VJkBr0I50Kxi47HRsluyDsnYYa48KFZIV+yTZJIpzGwvpaAbDrAK51XjbAjQdRE4SIDVlow3p2YRlhKxfcF8oHMOdON74bjMJXEf02QVYr6ZQeeDD6eazogw+oybYOA9SZGC+1x7JmutK3kFXnmOETMPu3q1yxoza37MGiAYWu0kv0j1zYg+ZupYfqo7TTUPVf1rBUPLuzph3IkS7HmrvIxcn03RJkRKNKF7+jh8LwhiMr36udfQMFEde4H52TAa8WLKvgya+fImuGrVZN/IPAvizQdaQwJaTWdKtlTM1RfFY81YjRthsOv6sr85+JHsf8NHJf+trARx6VkBAO5Kns4ZhT7O7NS/Z38XaBcKsZOguN0= rsa".into(),
        };
        assert!(validate_ssh_key(&ok_rsa).is_ok());
    }

    #[test]
    fn validates_real_key_formats_and_rejects_corrupt_blobs() {
        let ed = SshKey {
            name: "ed".into(),
            key_type: KeyType::SshEd25519,
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOE2mVCSc5rjSb4hAB4PO6kdwhKbY2yZgs3rAC+PaX2E test"
                .into(),
        };
        assert!(validate_ssh_key(&ed).is_ok());

        let ec = SshKey {
            name: "ec".into(),
            key_type: KeyType::EcdsaSha2Nistp256,
            public_key: "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBNTyj92c06rDFT/Pik+VfYpeM6VyGLdjDjfoBtxuauOPoF8EuI/bOUgbYjn/pNRhSAYQYC+vmD95fWNPsTvomdk= ec"
                .into(),
        };
        assert!(validate_ssh_key(&ec).is_ok());

        // base64 valid charset but not an SSH wire key
        let bad = SshKey {
            name: "bad".into(),
            key_type: KeyType::SshEd25519,
            public_key:
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOpsAdminKeyMaterialReplaceMe bad"
                    .into(),
        };
        assert!(validate_ssh_key(&bad).is_err());

        // weak ssh-rsa prefix rejected even when declared key_type is rsa512
        let weak = SshKey {
            name: "weak".into(),
            key_type: KeyType::SshRsaSha2512,
            public_key: "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDEUDkq7/9upEVNFtXYRmkpF9OI6E1GODbre4AA5QE4hz9Kk7VoMzIv0dEhJL18Pm7Vt/VgG60gg+LO61Kh/DxVeSqutp5DdTfu2KFk82drJB0owoRIVGoxgKiHPSa4pcH+rjt4NQ9Y350nUB61VJkBr0I50Kxi47HRsluyDsnYYa48KFZIV+yTZJIpzGwvpaAbDrAK51XjbAjQdRE4SIDVlow3p2YRlhKxfcF8oHMOdON74bjMJXEf02QVYr6ZQeeDD6eazogw+oybYOA9SZGC+1x7JmutK3kFXnmOETMPu3q1yxoza37MGiAYWu0kv0j1zYg+ZupYfqo7TTUPVf1rBUPLuzph3IkS7HmrvIxcn03RJkRKNKF7+jh8LwhiMr36udfQMFEde4H52TAa8WLKvgya+fImuGrVZN/IPAvizQdaQwJaTWdKtlTM1RfFY81YjRthsOv6sr85+JHsf8NHJf+trARx6VkBAO5Kns4ZhT7O7NS/Z38XaBcKsZOguN0= weak".to_string(),
        };
        assert!(validate_ssh_key(&weak).is_err());
    }

    #[test]
    fn rejects_recursive_acl_on_critical_path() {
        let acl = AclSpec {
            path: "/etc".into(),
            user: None,
            group: Some("developers".into()),
            perms: "rwx".into(),
            default_entry: false,
            recursive: true,
        };
        assert!(validate_acl(&acl).is_err());
    }

    #[test]
    fn rejects_break_glass_removal_target() {
        let p = base_policy();
        let err = ensure_not_break_glass_target(&p, "admin", "remove");
        assert!(err.is_err());
    }
}
