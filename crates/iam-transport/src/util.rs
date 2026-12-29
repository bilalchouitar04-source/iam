use iam_core::error::{IamError, Result};
use iam_core::model::{CommandResult, ObservedGroup, ObservedState, ObservedUser};
use std::collections::BTreeMap;

pub fn parse_passwd(content: &str) -> BTreeMap<String, ObservedUser> {
    let mut out = BTreeMap::new();
    for line in content.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() < 7 {
            continue;
        }
        let name = parts[0].to_string();
        let uid = parts[2].parse::<u32>().ok();
        let gid = parts[3].parse::<u32>().ok();
        let gecos = Some(parts[4].to_string()).filter(|s| !s.is_empty());
        let shell = Some(parts[6].to_string()).filter(|s| !s.is_empty());
        out.insert(
            name.clone(),
            ObservedUser {
                name,
                uid,
                gid,
                primary_group: None,
                shell,
                gecos,
                groups: vec![],
            },
        );
    }
    out
}

pub fn parse_group(content: &str) -> BTreeMap<String, ObservedGroup> {
    let mut out = BTreeMap::new();
    for line in content.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() < 4 {
            continue;
        }
        let name = parts[0].to_string();
        let gid = parts[2].parse::<u32>().ok();
        let members = if parts[3].trim().is_empty() {
            vec![]
        } else {
            parts[3]
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        };
        out.insert(name.clone(), ObservedGroup { name, gid, members });
    }
    out
}

pub fn attach_primary_groups(
    users: &mut BTreeMap<String, ObservedUser>,
    groups: &BTreeMap<String, ObservedGroup>,
) {
    let mut gid_to_name: BTreeMap<u32, String> = BTreeMap::new();
    for g in groups.values() {
        if let Some(gid) = g.gid {
            gid_to_name.insert(gid, g.name.clone());
        }
    }
    for user in users.values_mut() {
        if let Some(gid) = user.gid {
            user.primary_group = gid_to_name.get(&gid).cloned();
        }
        // Supplemental groups from /etc/group membership (primary-group-only membership excluded).
        let mut supplemental = Vec::new();
        for g in groups.values() {
            if g.members.iter().any(|m| m == &user.name) {
                supplemental.push(g.name.clone());
            }
        }
        supplemental.sort();
        supplemental.dedup();
        user.groups = supplemental;
    }
}

pub fn parse_authorized_keys(content: &str) -> Vec<String> {
    content
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.to_string())
        .collect()
}

/// Parse getfacl output into canonical ACL rule strings matching AclSpec::setfacl_arg
/// (e.g. "u:alice:rwx", "g:devs:r-x", "d:u:alice:rwx"). Base entries and masks are skipped.
pub fn parse_getfacl(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split(':').collect();
        let normalized = match parts.as_slice() {
            ["user", name, perms] if !name.is_empty() => Some(format!("u:{name}:{perms}")),
            ["group", name, perms] if !name.is_empty() => Some(format!("g:{name}:{perms}")),
            ["default", "user", name, perms] if !name.is_empty() => {
                Some(format!("d:u:{name}:{perms}"))
            }
            ["default", "group", name, perms] if !name.is_empty() => {
                Some(format!("d:g:{name}:{perms}"))
            }
            _ => None,
        };
        if let Some(n) = normalized {
            out.push(n);
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Parse multi-file `getfacl -p` output into a map of file path -> canonical ACL rule strings.
pub fn parse_getfacl_blocks(stdout: &str) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current_path: Option<String> = None;
    let mut body = String::new();
    for raw in stdout.lines() {
        if let Some(rest) = raw.strip_prefix("# file:") {
            if let Some(p) = current_path.take() {
                out.insert(p, parse_getfacl(&body));
            }
            body.clear();
            let p = rest.trim();
            if !p.is_empty() {
                current_path = Some(p.to_string());
            }
        } else if current_path.is_some() {
            body.push_str(raw);
            body.push('\n');
        }
    }
    if let Some(p) = current_path {
        out.insert(p, parse_getfacl(&body));
    }
    out
}

pub fn shell_single_quote(s: &str) -> String {
    // Safe single-quote escaping for POSIX shells: ' -> '"'"'
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

pub fn ensure_safe_name_token(name: &str) -> Result<()> {
    // Strict allowlist for usernames/group names passed as command args.
    // Must start with lowercase letter or '_' (never '-', preventing option injection).
    let mut chars = name.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c == '_');
    let rest_ok =
        chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if name.is_empty() || name.len() > 32 || !first_ok || !rest_ok {
        return Err(IamError::Validation(format!("unsafe name token: {name}")));
    }
    Ok(())
}

pub fn ensure_managed_sudoers_filename(name: &str) -> Result<()> {
    let ok = name.starts_with("managed-")
        && name.len() > "managed-".len()
        && name.len() <= 90
        && !name.contains('.')
        && !name.contains('/')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if !ok {
        return Err(IamError::Validation(format!(
            "unsafe managed sudoers filename: {name}"
        )));
    }
    Ok(())
}

pub fn ensure_safe_abs_path(path: &str) -> Result<()> {
    let ok = path.starts_with('/')
        && path.len() > 1
        && path.len() <= 256
        && !path.split('/').any(|seg| seg == "..")
        && path.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '@' | '+' | '%')
        });
    if !ok {
        return Err(IamError::Validation(format!(
            "unsafe absolute path: {path}"
        )));
    }
    Ok(())
}

pub fn command_result(command: impl Into<String>, output: std::process::Output) -> CommandResult {
    CommandResult {
        command: command.into(),
        exit_code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    }
}

pub fn build_observed_state(
    host: &str,
    passwd: &str,
    group: &str,
    sudoers_files: BTreeMap<String, String>,
    authorized_keys: BTreeMap<String, Vec<String>>,
) -> ObservedState {
    let mut users = parse_passwd(passwd);
    let groups = parse_group(group);
    attach_primary_groups(&mut users, &groups);
    ObservedState {
        host: host.to_string(),
        users,
        groups,
        sudoers_files,
        authorized_keys,
        acls: BTreeMap::new(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn shell_quote_escapes_single_quotes() {
        assert_eq!(shell_single_quote("a'b"), "'a'\"'\"'b'");
        assert_eq!(shell_single_quote("plain"), "'plain'");
    }

    #[test]
    fn rejects_option_injection_names() {
        assert!(ensure_safe_name_token("-oProxyCommand=evil").is_err());
        assert!(ensure_safe_name_token("--bad").is_err());
        assert!(ensure_safe_name_token("alice_1").is_ok());
        assert!(ensure_safe_name_token("_svc").is_ok());
    }

    #[test]
    fn validates_managed_sudoers_filenames() {
        assert!(ensure_managed_sudoers_filename("managed-dev-ops").is_ok());
        assert!(ensure_managed_sudoers_filename("managed-DevOps").is_ok());
        assert!(ensure_managed_sudoers_filename("managed-a.bak").is_err());
        assert!(ensure_managed_sudoers_filename("sudoers").is_err());
        assert!(ensure_managed_sudoers_filename("managed-").is_err());
        assert!(ensure_managed_sudoers_filename("managed-../x").is_err());
    }

    #[test]
    fn parses_getfacl_entries() {
        let sample = "# file: /srv/app\nuser::rwx\nuser:alice:rwx\t#effective:r--\ngroup:devs:r-x\nmask::rwx\nother::r--\ndefault:user:bob:r--\ndefault:group:devs:rwx\n";
        let got = parse_getfacl(sample);
        assert_eq!(
            got,
            vec!["d:g:devs:rwx", "d:u:bob:r--", "g:devs:r-x", "u:alice:rwx"]
        );
    }

    #[test]
    fn parses_getfacl_blocks_multiple_files() {
        let out = "# file: /a\nuser::rw-\nuser:alice:r--\n\n# file: /b\nuser::rw-\ndefault:user:bob:rwx\n";
        let m = parse_getfacl_blocks(out);
        assert_eq!(m.get("/a").unwrap(), &vec!["u:alice:r--".to_string()]);
        assert_eq!(m.get("/b").unwrap(), &vec!["d:u:bob:rwx".to_string()]);
    }

    #[test]
    fn rejects_dotdot_paths() {
        assert!(ensure_safe_abs_path("/srv/../etc").is_err());
        assert!(ensure_safe_abs_path("/srv/app").is_ok());
    }
}
