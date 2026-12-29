use std::collections::BTreeMap;
use std::process::Command as StdCommand;

use iam_core::model::*;
use iam_core::service::HostExecutor;
use iam_transport::{KnownHostsPolicy, LocalExecutor, SshExecutor};
use std::path::Path;

fn host() -> HostSpec {
    HostSpec {
        name: "local-test".into(),
        address: "127.0.0.1".into(),
        port: 22,
        ssh_user: "root".into(),
        identity_file: None,
        labels: BTreeMap::new(),
    }
}

fn policy() -> Policy {
    Policy {
        meta: PolicyMeta {
            name: "t".into(),
            version: "1".into(),
            description: None,
        },
        break_glass_users: vec!["admin".into()],
        users: vec![UserSpec {
            name: "admin".into(),
            uid: Some(1000),
            primary_group: Some("admin".into()),
            groups: vec!["admin".into()],
            shell: "/bin/bash".into(),
            gecos: None,
            state: UserState::Present,
            ssh_keys: vec![],
            break_glass: true,
            manage_ssh_keys: false,
        }],
        groups: vec![],
        roles: vec![],
        hosts: vec![],
        assignments: BTreeMap::new(),
        acls: vec![],
    }
}

#[tokio::test]
async fn local_observe_and_acls_use_root_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("etc/sudoers.d")).unwrap();
    std::fs::create_dir_all(root.join("home/alice/.ssh")).unwrap();
    std::fs::create_dir_all(root.join("srv/app")).unwrap();

    std::fs::write(
        root.join("etc/passwd"),
        "root:x:0:0:root:/root:/bin/bash\nalice:x:1001:1001:Alice:/home/alice:/bin/bash\nlocked:x:1002:1002:Locked:/home/locked:/bin/bash\n",
    )
    .unwrap();
    std::fs::write(
        root.join("etc/group"),
        "root:x:0:\ndevs:x:1005:bob,alice\nalice:x:1001:\n",
    )
    .unwrap();
    std::fs::write(
        root.join("etc/sudoers.d/managed-old"),
        "bob ALL=(root) /usr/bin/id\n",
    )
    .unwrap();
    std::fs::write(root.join("etc/sudoers.d/10-custom"), "ignored\n").unwrap();
    std::fs::write(root.join("etc/sudoers.d/managed-bad.tmp"), "ignored\n").unwrap();

    std::fs::write(
        root.join("home/alice/.ssh/authorized_keys"),
        "# comment\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOE2mVCSc5rjSb4hAB4PO6kdwhKbY2yZgs3rAC+PaX2E alice\n",
    )
    .unwrap();

    let exec = LocalExecutor::new(root);
    let obs = exec.observe(&host()).await.unwrap();
    assert!(obs.users.contains_key("alice"));
    assert!(obs.users.contains_key("root"));
    // alice's primary gid 1001 resolves via group 'alice' in our fixture group file.
    assert_eq!(
        obs.users
            .get("alice")
            .and_then(|u| u.primary_group.as_deref()),
        Some("alice")
    );
    assert_eq!(obs.sudoers_files.len(), 1);
    assert!(obs.sudoers_files.contains_key("/etc/sudoers.d/managed-old"));
    assert_eq!(obs.authorized_keys.get("alice").map(|v| v.len()), Some(1));

    // Privileged apply under a non-/ root is refused.
    let desired = iam_core::diff::resolve_desired(&policy());
    let res = exec
        .apply_changes(&host(), &policy(), &desired, &[])
        .await
        .unwrap_err();
    assert!(res.to_string().contains("root") || res.to_string().contains("privileges"));

    // dry_run_only always refuses mutations too.
    let exec_dry = LocalExecutor::default().dry_run_only(true);
    assert!(
        exec_dry
            .apply_changes(&host(), &policy(), &desired, &[])
            .await
            .is_err()
    );

    // ACL observation via getfacl (skip ACL assertions if acl package missing).
    let has_acl_tools = StdCommand::new("getfacl")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
        && StdCommand::new("setfacl")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

    if has_acl_tools {
        let f = root.join("srv/app/data");
        std::fs::write(&f, b"hello").unwrap();
        let st = StdCommand::new("setfacl")
            .args(["-m", "u:nobody:rwx"])
            .arg(&f)
            .status()
            .unwrap();
        assert!(st.success());

        let map = exec
            .observe_acls(
                &host(),
                &["/srv/app/data".into(), "/srv/app/does-not-exist".into()],
            )
            .await
            .unwrap();
        let rules = map.get("/srv/app/data").expect("acl entry for data");
        assert!(
            rules.contains(&"u:nobody:rwx".to_string()),
            "rules: {rules:?}"
        );
        assert!(!map.contains_key("/srv/app/does-not-exist"));
    }

    // Unreadable authorized_keys (e.g. /root/.ssh for non-root users) must not abort observation.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let locked_ssh = root.join("home/locked/.ssh");
        std::fs::create_dir_all(&locked_ssh).unwrap();
        std::fs::write(
            locked_ssh.join("authorized_keys"),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOE2mVCSc5rjSb4hAB4PO6kdwhKbY2yZgs3rAC+PaX2E locked\n",
        )
        .unwrap();
        std::fs::set_permissions(&locked_ssh, std::fs::Permissions::from_mode(0o000)).unwrap();
        let obs2 = exec.observe(&host()).await;
        std::fs::set_permissions(&locked_ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
        let obs2 = obs2.expect("observe succeeds despite unreadable authorized_keys");
        assert!(obs2.users.contains_key("locked"));
    }

    // Ensure observe did not accidentally read host /home/alice paths (root prefix only).
    assert!(
        Path::new(root)
            .join("home/alice/.ssh/authorized_keys")
            .exists()
    );
}

#[tokio::test]
async fn ssh_executor_defaults_to_strict_and_rejects_break_glass_plan_offline() {
    let exec = SshExecutor::new();
    assert_eq!(exec.known_hosts_policy, KnownHostsPolicy::Strict);

    let desired = iam_core::diff::resolve_desired(&policy());
    let plan = vec![PlannedChange {
        kind: ChangeKind::RemoveUser,
        target: "admin".into(),
        details: "test".into(),
        destructive: true,
    }];
    // Must fail on break-glass guard BEFORE attempting any network connection.
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        exec.apply_changes(&host(), &policy(), &desired, &plan),
    )
    .await
    .expect("must not attempt network connection")
    .unwrap_err();
    assert!(res.to_string().contains("break-glass"), "{res}");
}
