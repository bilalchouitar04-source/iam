use crate::model::*;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default)]
pub struct DesiredState {
    pub users: BTreeMap<String, UserSpec>,
    pub groups: BTreeMap<String, GroupSpec>,
    pub sudoers: BTreeMap<String, String>, // filename (managed-*) -> content
    pub authorized_keys: BTreeMap<String, Vec<String>>, // username -> canonical managed key lines
}

pub fn resolve_desired(policy: &Policy) -> DesiredState {
    let mut users = BTreeMap::new();
    for u in &policy.users {
        users.insert(u.name.clone(), u.clone());
    }
    let mut groups = BTreeMap::new();
    for g in &policy.groups {
        groups.insert(g.name.clone(), g.clone());
    }

    // Resolve role assignments into supplemental groups and sudoers.
    let mut role_by_name: BTreeMap<String, &RoleSpec> = BTreeMap::new();
    for r in &policy.roles {
        role_by_name.insert(r.name.clone(), r);
    }

    for (user_name, roles) in &policy.assignments {
        if let Some(user) = users.get_mut(user_name) {
            if user.state == UserState::Absent {
                continue;
            }
            for role_name in roles {
                if let Some(role) = role_by_name.get(role_name) {
                    for g in &role.groups {
                        if !user.groups.iter().any(|x| x == g) {
                            user.groups.push(g.clone());
                        }
                    }
                }
            }
        }
    }

    // Explicit group.members also imply supplemental group membership for present users.
    for g in &policy.groups {
        if g.state != UserState::Present {
            continue;
        }
        for m in &g.members {
            if let Some(u) = users.get_mut(m)
                && u.state == UserState::Present
                && !u.groups.contains(&g.name)
            {
                u.groups.push(g.name.clone());
            }
        }
    }

    for u in users.values_mut() {
        u.groups.sort();
        u.groups.dedup();
    }

    // Sudoers files: one managed file per role that grants sudo and has assigned users.
    let mut role_members: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (user_name, roles) in &policy.assignments {
        let user_is_present = users
            .get(user_name)
            .map(|u| u.state == UserState::Present)
            .unwrap_or(false);
        if !user_is_present {
            continue;
        }
        for role_name in roles {
            role_members
                .entry(role_name.clone())
                .or_default()
                .push(user_name.clone());
        }
    }
    for members in role_members.values_mut() {
        members.sort();
        members.dedup();
    }

    let mut sudoers = BTreeMap::new();
    for role in &policy.roles {
        if matches!(role.sudo.mode, SudoMode::None) {
            continue;
        }
        let members = role_members.get(&role.name).cloned().unwrap_or_default();
        if members.is_empty() {
            continue;
        }
        let content = render_sudoers(role, &members);
        let fname = format!("managed-{}", sanitize_name(&role.name));
        sudoers.insert(fname, content);
    }

    // Manage authorized_keys for non-break-glass present users with declared keys,
    // or explicitly opted in via manage_ssh_keys (allows revoking all keys with ssh_keys: []).
    let mut authorized_keys = BTreeMap::new();
    for u in &policy.users {
        if u.state != UserState::Present || (u.ssh_keys.is_empty() && !u.manage_ssh_keys) {
            continue;
        }
        if crate::validation::is_break_glass(policy, &u.name) {
            continue;
        }
        let mut lines: Vec<String> = u
            .ssh_keys
            .iter()
            .map(|k| {
                let mut fields = k.public_key.split_whitespace();
                let ty = fields.next().unwrap_or_default();
                let b64 = fields.next().unwrap_or_default();
                format!("{ty} {b64} iam:{}", k.name)
            })
            .collect();
        lines.sort();
        lines.dedup();
        authorized_keys.insert(u.name.clone(), lines);
    }

    DesiredState {
        users,
        groups,
        sudoers,
        authorized_keys,
    }
}

/// Desired member list for a group: explicit group.members plus users whose effective groups include it.
pub fn desired_group_members(desired: &DesiredState, group: &GroupSpec) -> Vec<String> {
    let mut out: Vec<String> = group.members.clone();
    for u in desired.users.values() {
        if u.state == UserState::Present && u.groups.iter().any(|g| g == &group.name) {
            out.push(u.name.clone());
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Returns map of path -> missing ACL rule strings (canonical setfacl form, e.g. "u:alice:rwx").
pub fn missing_acl_rules(
    policy: &Policy,
    observed: &ObservedState,
) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for acl in &policy.acls {
        let rule = acl.setfacl_arg();
        let satisfied = observed
            .acls
            .get(&acl.path)
            .map(|rules| rules.iter().any(|r| r == &rule))
            .unwrap_or(false);
        if !satisfied {
            out.entry(acl.path.clone()).or_default().push(rule);
        }
    }
    for rules in out.values_mut() {
        rules.sort();
        rules.dedup();
    }
    out
}

pub fn sanitize_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn render_sudoers(role: &RoleSpec, members: &[String]) -> String {
    let mut out = String::new();
    out.push_str("# Managed by policyd-iam. DO NOT EDIT MANUALLY.\n");
    out.push_str(&format!("# Role: {}\n", role.name));
    let spec = if role.sudo.nopasswd { "NOPASSWD:" } else { "" };
    let runas = &role.sudo.runas;
    match role.sudo.mode {
        SudoMode::Full => {
            for user in members {
                out.push_str(&format!("{user} ALL=({runas}) {spec}ALL\n"));
            }
        }
        SudoMode::Limited => {
            let cmds = role.sudo.allowed_commands.join(", ");
            for user in members {
                out.push_str(&format!("{user} ALL=({runas}) {spec}{cmds}\n"));
            }
        }
        SudoMode::None => {}
    }
    out
}

fn normalize(s: &str) -> String {
    s.lines()
        .map(|l| l.trim_end())
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

fn is_managed_sudoers_path(path: &str) -> bool {
    let Some(fname) = path.strip_prefix("/etc/sudoers.d/") else {
        return false;
    };
    fname.starts_with("managed-")
        && !fname.contains('.')
        && fname.len() > "managed-".len()
        && !fname.contains('/')
}

fn sorted_strings(items: &[String]) -> Vec<String> {
    let mut v: Vec<String> = items.iter().map(|s| s.trim().to_string()).collect();
    v.retain(|s| !s.is_empty());
    v.sort();
    v.dedup();
    v
}

pub fn diff_policy(policy: &Policy, observed: &ObservedState) -> Vec<DriftItem> {
    let desired = resolve_desired(policy);
    let mut drifts = Vec::new();

    for (name, user) in &desired.users {
        match user.state {
            UserState::Present => match observed.users.get(name) {
                None => drifts.push(DriftItem {
                    kind: DriftKind::MissingUser,
                    target: name.clone(),
                    details: "user exists in policy but not on host".into(),
                }),
                Some(obs) => {
                    let mut mismatches = Vec::new();
                    if let Some(uid) = user.uid
                        && obs.uid != Some(uid)
                    {
                        mismatches.push(format!("uid expected {uid} got {:?}", obs.uid));
                    }
                    if obs.shell.as_deref() != Some(user.shell.as_str()) {
                        mismatches
                            .push(format!("shell expected {} got {:?}", user.shell, obs.shell));
                    }
                    if let Some(pg) = &user.primary_group
                        && obs.primary_group.as_deref() != Some(pg.as_str())
                    {
                        mismatches.push(format!(
                            "primary_group expected {pg} got {:?}",
                            obs.primary_group
                        ));
                    }
                    let dn = sorted_strings(&user.groups);
                    let on = sorted_strings(&obs.groups);
                    if dn != on {
                        mismatches.push(format!("supplemental groups expected {dn:?} got {on:?}"));
                    }
                    if !mismatches.is_empty() {
                        drifts.push(DriftItem {
                            kind: DriftKind::UserMismatch,
                            target: name.clone(),
                            details: mismatches.join("; "),
                        });
                    }
                }
            },
            UserState::Absent => {
                if observed.users.contains_key(name) {
                    drifts.push(DriftItem {
                        kind: DriftKind::ExtraUser,
                        target: name.clone(),
                        details: "user is marked absent in policy but exists on host".into(),
                    });
                }
            }
        }
    }

    for (name, group) in &desired.groups {
        match group.state {
            UserState::Present => match observed.groups.get(name) {
                None => drifts.push(DriftItem {
                    kind: DriftKind::MissingGroup,
                    target: name.clone(),
                    details: "group exists in policy but not on host".into(),
                }),
                Some(obs) => {
                    let mut mismatches = Vec::new();
                    if let Some(gid) = group.gid
                        && obs.gid != Some(gid)
                    {
                        mismatches.push(format!("gid expected {gid} got {:?}", obs.gid));
                    }
                    let desired_members = desired_group_members(&desired, group);
                    let mut obs_members = obs.members.clone();
                    obs_members.sort();
                    if desired_members != obs_members {
                        mismatches.push(format!(
                            "members expected {desired_members:?} got {obs_members:?}"
                        ));
                    }
                    if !mismatches.is_empty() {
                        drifts.push(DriftItem {
                            kind: DriftKind::GroupMismatch,
                            target: name.clone(),
                            details: mismatches.join("; "),
                        });
                    }
                }
            },
            UserState::Absent => {
                if observed.groups.contains_key(name) {
                    drifts.push(DriftItem {
                        kind: DriftKind::ExtraGroup,
                        target: name.clone(),
                        details: "group is marked absent in policy but exists on host".into(),
                    });
                }
            }
        }
    }

    // Sudoers drift: compare managed files and detect stale managed files.
    for (fname, desired_content) in &desired.sudoers {
        let key = format!("/etc/sudoers.d/{fname}");
        match observed.sudoers_files.get(&key) {
            None => drifts.push(DriftItem {
                kind: DriftKind::SudoMismatch,
                target: key,
                details: "managed sudoers file missing".into(),
            }),
            Some(actual) => {
                if normalize(actual) != normalize(desired_content) {
                    drifts.push(DriftItem {
                        kind: DriftKind::SudoMismatch,
                        target: key,
                        details: "managed sudoers content differs".into(),
                    });
                }
            }
        }
    }
    for observed_path in observed.sudoers_files.keys() {
        if is_managed_sudoers_path(observed_path) {
            let fname = observed_path.trim_start_matches("/etc/sudoers.d/");
            if !desired.sudoers.contains_key(fname) {
                drifts.push(DriftItem {
                    kind: DriftKind::SudoMismatch,
                    target: observed_path.clone(),
                    details: "stale managed sudoers file not in desired policy".into(),
                });
            }
        }
    }

    // Authorized keys drift (only for users whose keys are managed by policy).
    for (user, desired_keys) in &desired.authorized_keys {
        let actual = observed
            .authorized_keys
            .get(user)
            .cloned()
            .unwrap_or_default();
        let desired_norm = sorted_strings(desired_keys);
        let actual_norm = sorted_strings(&actual);
        if desired_norm != actual_norm {
            drifts.push(DriftItem {
                kind: DriftKind::AuthorizedKeysMismatch,
                target: user.clone(),
                details: format!(
                    "authorized_keys differ (desired {} managed keys, observed {} non-comment lines)",
                    desired_norm.len(),
                    actual_norm.len()
                ),
            });
        }
    }

    // POSIX ACL drift.
    for (path, missing) in missing_acl_rules(policy, observed) {
        drifts.push(DriftItem {
            kind: DriftKind::AclMismatch,
            target: path,
            details: format!("missing ACL rules: {}", missing.join(", ")),
        });
    }

    drifts
}

pub fn plan_changes(policy: &Policy, observed: &ObservedState) -> Vec<PlannedChange> {
    let desired = resolve_desired(policy);
    let mut changes = Vec::new();

    for (name, user) in &desired.users {
        if crate::validation::is_break_glass(policy, name) {
            // Break-glass users are never created, modified, or removed by policy apply.
            continue;
        }
        match user.state {
            UserState::Present => {
                if let Some(obs) = observed.users.get(name) {
                    let mut details = Vec::new();
                    if let Some(uid) = user.uid
                        && obs.uid != Some(uid)
                    {
                        details.push(format!("uid->{uid}"));
                    }
                    if obs.shell.as_deref() != Some(user.shell.as_str()) {
                        details.push(format!("shell->{}", user.shell));
                    }
                    if let Some(pg) = &user.primary_group
                        && obs.primary_group.as_deref() != Some(pg.as_str())
                    {
                        details.push(format!("primary_group->{pg}"));
                    }
                    if sorted_strings(&obs.groups) != sorted_strings(&user.groups) {
                        details.push(format!("groups->[{}]", user.groups.join(",")));
                    }
                    if !details.is_empty() {
                        changes.push(PlannedChange {
                            kind: ChangeKind::UpdateUser,
                            target: name.clone(),
                            details: details.join(", "),
                            destructive: false,
                        });
                    }
                } else {
                    changes.push(PlannedChange {
                        kind: ChangeKind::CreateUser,
                        target: name.clone(),
                        details: format!(
                            "create user {} (uid={:?}, shell={})",
                            name, user.uid, user.shell
                        ),
                        destructive: false,
                    });
                }
            }
            UserState::Absent => {
                if observed.users.contains_key(name) {
                    changes.push(PlannedChange {
                        kind: ChangeKind::RemoveUser,
                        target: name.clone(),
                        details: "remove user (account only; home directory retained)".into(),
                        destructive: true,
                    });
                }
            }
        }
    }

    for (name, group) in &desired.groups {
        match group.state {
            UserState::Present => match observed.groups.get(name) {
                None => changes.push(PlannedChange {
                    kind: ChangeKind::CreateGroup,
                    target: name.clone(),
                    details: format!("create group {name} (gid={:?})", group.gid),
                    destructive: false,
                }),
                Some(obs) => {
                    let mut details = Vec::new();
                    if let Some(gid) = group.gid
                        && obs.gid != Some(gid)
                    {
                        details.push(format!("gid->{gid}"));
                    }
                    let desired_members = desired_group_members(&desired, group);
                    if sorted_strings(&obs.members) != sorted_strings(&desired_members) {
                        details.push(format!("members->[{}]", desired_members.join(",")));
                    }
                    if !details.is_empty() {
                        changes.push(PlannedChange {
                            kind: ChangeKind::UpdateGroup,
                            target: name.clone(),
                            details: details.join(", "),
                            destructive: false,
                        });
                    }
                }
            },
            UserState::Absent => {
                if observed.groups.contains_key(name) {
                    changes.push(PlannedChange {
                        kind: ChangeKind::RemoveGroup,
                        target: name.clone(),
                        details: "remove group".into(),
                        destructive: true,
                    });
                }
            }
        }
    }

    for (fname, desired_content) in &desired.sudoers {
        let key = format!("/etc/sudoers.d/{fname}");
        let needs = match observed.sudoers_files.get(&key) {
            None => true,
            Some(actual) => normalize(actual) != normalize(desired_content),
        };
        if needs {
            changes.push(PlannedChange {
                kind: ChangeKind::UpdateSudoers,
                target: key,
                details: "install/update managed sudoers file".into(),
                destructive: false,
            });
        }
    }
    for observed_path in observed.sudoers_files.keys() {
        if is_managed_sudoers_path(observed_path) {
            let fname = observed_path.trim_start_matches("/etc/sudoers.d/");
            if !desired.sudoers.contains_key(fname) {
                changes.push(PlannedChange {
                    kind: ChangeKind::RemoveSudoers,
                    target: observed_path.clone(),
                    details: "remove stale managed sudoers file".into(),
                    destructive: true,
                });
            }
        }
    }

    for (user, desired_keys) in &desired.authorized_keys {
        if crate::validation::is_break_glass(policy, user) {
            continue;
        }
        let actual = observed
            .authorized_keys
            .get(user)
            .cloned()
            .unwrap_or_default();
        if sorted_strings(desired_keys) != sorted_strings(&actual) {
            changes.push(PlannedChange {
                kind: ChangeKind::UpdateAuthorizedKeys,
                target: user.clone(),
                details: "update managed authorized_keys".into(),
                destructive: false,
            });
        }
    }

    for (path, missing) in missing_acl_rules(policy, observed) {
        changes.push(PlannedChange {
            kind: ChangeKind::UpdateAcl,
            target: path,
            details: format!("enforce ACL rules: {}", missing.join(", ")),
            destructive: false,
        });
    }

    changes
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn sample_policy() -> Policy {
        Policy {
            meta: PolicyMeta {
                name: "p".into(),
                version: "1".into(),
                description: None,
            },
            break_glass_users: vec!["admin".into()],
            users: vec![
                UserSpec {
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
                },
                UserSpec {
                    name: "alice".into(),
                    uid: Some(1001),
                    primary_group: Some("devs".into()),
                    groups: vec!["devs".into()],
                    shell: "/bin/bash".into(),
                    gecos: None,
                    state: UserState::Present,
                    ssh_keys: vec![],
                    break_glass: false,
                    manage_ssh_keys: false,
                },
            ],
            groups: vec![
                GroupSpec {
                    name: "admins".into(),
                    gid: Some(1000),
                    members: vec!["admin".into()],
                    state: UserState::Present,
                },
                GroupSpec {
                    name: "devs".into(),
                    gid: Some(1001),
                    members: vec!["alice".into()],
                    state: UserState::Present,
                },
            ],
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
            hosts: vec![],
            assignments: BTreeMap::from([("admin".into(), vec!["admin".into()])]),
            acls: Vec::new(),
        }
    }

    fn empty_observed() -> ObservedState {
        ObservedState {
            host: "h".into(),
            users: BTreeMap::new(),
            groups: BTreeMap::new(),
            sudoers_files: BTreeMap::new(),
            authorized_keys: BTreeMap::new(),
            acls: BTreeMap::new(),
        }
    }

    #[test]
    fn plans_missing_user() {
        let policy = sample_policy();
        let observed = empty_observed();
        let changes = plan_changes(&policy, &observed);
        assert!(
            changes
                .iter()
                .any(|c| c.target == "alice" && matches!(c.kind, ChangeKind::CreateUser))
        );
    }

    #[test]
    fn renders_sudoers() {
        let role = RoleSpec {
            name: "dev".into(),
            groups: vec![],
            sudo: SudoSpec {
                mode: SudoMode::Limited,
                allowed_commands: vec!["/usr/bin/systemctl".into()],
                nopasswd: false,
                runas: "root".into(),
            },
        };
        let s = render_sudoers(&role, &["alice".into()]);
        assert!(s.contains("alice ALL=(root) /usr/bin/systemctl"));
        assert!(s.contains("Managed by policyd-iam"));
    }

    #[test]
    fn break_glass_never_planned_or_keys_managed() {
        let mut policy = sample_policy();
        policy.users[0].shell = "/bin/zsh".into();
        policy.users[0].ssh_keys = vec![SshKey {
            name: "bg".into(),
            key_type: KeyType::SshEd25519,
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOE2mVCSc5rjSb4hAB4PO6kdwhKbY2yZgs3rAC+PaX2E bg"
                .into(),
        }];
        policy.users.push(UserSpec {
            name: "gone-admin".into(),
            uid: Some(1500),
            primary_group: None,
            groups: vec![],
            shell: "/bin/bash".into(),
            gecos: None,
            state: UserState::Absent,
            ssh_keys: vec![],
            break_glass: true,
            manage_ssh_keys: false,
        });
        policy.break_glass_users.push("gone-admin".into());

        let mut obs = empty_observed();
        obs.users.insert(
            "admin".into(),
            ObservedUser {
                name: "admin".into(),
                uid: Some(1000),
                gid: Some(1000),
                primary_group: Some("admins".into()),
                shell: Some("/bin/bash".into()),
                gecos: None,
                groups: vec!["admins".into()],
            },
        );
        obs.users.insert(
            "gone-admin".into(),
            ObservedUser {
                name: "gone-admin".into(),
                uid: Some(1500),
                ..Default::default()
            },
        );
        obs.authorized_keys
            .insert("admin".into(), vec!["ssh-ed25519 AAAA old".into()]);

        let plan = plan_changes(&policy, &obs);
        assert!(
            plan.iter()
                .all(|c| c.target != "admin" && c.target != "gone-admin"),
            "unexpected plan for break-glass: {plan:?}"
        );

        // diff_policy still reports drift on break-glass for visibility.
        let drift = diff_policy(&policy, &obs);
        assert!(drift.iter().any(|d| d.target == "admin"));
    }

    #[test]
    fn acl_plan_only_when_missing() {
        let mut policy = sample_policy();
        policy.acls = vec![AclSpec {
            path: "/srv/app".into(),
            user: None,
            group: Some("devs".into()),
            perms: "rwx".into(),
            default_entry: false,
            recursive: false,
        }];
        let mut obs = empty_observed();
        assert!(
            plan_changes(&policy, &obs)
                .iter()
                .any(|c| c.kind == ChangeKind::UpdateAcl)
        );
        assert!(
            diff_policy(&policy, &obs)
                .iter()
                .any(|d| d.kind == DriftKind::AclMismatch)
        );

        obs.acls
            .insert("/srv/app".into(), vec!["g:devs:rwx".into()]);
        assert!(
            plan_changes(&policy, &obs)
                .iter()
                .all(|c| c.kind != ChangeKind::UpdateAcl)
        );
        assert!(
            diff_policy(&policy, &obs)
                .iter()
                .all(|d| d.kind != DriftKind::AclMismatch)
        );
    }

    #[test]
    fn stale_managed_sudoers_is_planned_explicitly() {
        let policy = sample_policy();
        let mut obs = empty_observed();
        obs.sudoers_files
            .insert("/etc/sudoers.d/managed-old".into(), "old".into());
        let plan = plan_changes(&policy, &obs);
        assert!(
            plan.iter()
                .any(|c| c.kind == ChangeKind::RemoveSudoers && c.destructive)
        );
        assert!(
            diff_policy(&policy, &obs)
                .iter()
                .any(|d| d.target == "/etc/sudoers.d/managed-old")
        );
    }

    #[test]
    fn users_without_declared_keys_are_not_key_managed() {
        let policy = sample_policy();
        let desired = resolve_desired(&policy);
        assert!(!desired.authorized_keys.contains_key("alice"));
    }
}
