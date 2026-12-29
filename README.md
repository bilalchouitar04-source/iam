# policyd-iam

**policyd-iam** is an open-source, declarative Linux IAM & permission policy manager written in Rust.

Define users, groups, role assignments, SSH `authorized_keys`, sudo rules, and POSIX ACLs in a YAML or TOML policy, then inspect drift, dry-run changes, and safely apply them to remote hosts over SSH or to the local machine.

- **CLI:** `iamctl`
- **Desktop GUI:** `iam-gui`
- **Core invariant:** both UIs call the same `PolicyService` API in `iam-core`. Neither UI touches SQLite, SSH, or system IAM commands directly.

---

## Contents

- [Why](#why)
- [Features](#features)
- [Architecture](#architecture)
- [Safety model](#safety-model)
- [Install](#install)
- [Quickstart](#quickstart)
- [CLI reference (`iamctl`)](#cli-reference-iamctl)
- [Desktop GUI (`iam-gui`)](#desktop-gui-iam-gui)
- [Policy format](#policy-format)
- [How apply works](#how-apply-works)
- [Audit log](#audit-log)
- [Development](#development)
- [Scope & limitations](#scope--limitations)
- [License](#license)

---

## Why

Managing Linux accounts and privileges with ad-hoc scripts or hand edits drifts over time:

- leftover sudo rules and SSH keys accumulate silently;
- a single bad `/etc/sudoers` edit can lock out every administrator;
- nobody can prove who changed access or whether the audit trail was altered.

**policyd-iam** makes IAM declarative, reviewable, and auditable, with lockout prevention and fail-closed defaults built in.

---

## Features

- **Declarative policy (YAML/TOML):** users, groups, roles, user-to-role assignments, sudo policy, POSIX ACLs, break-glass accounts, and host inventory.
- **Strict validation:**
  - usernames and group names must match `^[a-z_][a-z0-9_-]{0,31}$` (cannot start with `-`, so option injection into `useradd`/`usermod` is impossible);
  - `root` cannot be a managed user, managed group, or ACL target principal, and managed UIDs/GIDs must be `>= 1000` with no duplicates;
  - shells and paths must be clean absolute paths (`..` segments rejected); `ssh_user` and `address` are restricted to safe character allowlists;
  - sudo `limited` rules require explicit absolute command paths (no wildcards or inline shell strings).
- **SSH key policy:**
  - literal prefix allowlist: `ssh-ed25519`, `ecdsa-sha2-nistp256`, `rsa-sha2-512` (`key_type` in policy: `ssh_ed25519`, `ecdsa_sha2_nistp256`, `ssh_rsa_sha2512`);
  - weak `ssh-rsa` (SHA-1 signature algorithm) lines are rejected even when `key_type` says RSA;
  - base64 payloads are decoded and checked against SSH wire format (algorithm string, key length/curve/point, modulus size, and no trailing garbage).
- **Convergent IAM state:**
  - group membership converges in both directions (`usermod -G` and `gpasswd -M` for planned groups);
  - SSH `authorized_keys` are managed for present, non-break-glass users that declare keys or set `manage_ssh_keys: true` (setting `manage_ssh_keys: true` with `ssh_keys: []` revokes all keys); users with `ssh_keys: []` and `manage_ssh_keys: false` keep their existing keys untouched;
  - `state: absent` users/groups are removed (`userdel` without `-r`, so home directories are retained), and stale `managed-*` sudoers files are removed via explicit `RemoveSudoers` changes;
  - POSIX ACLs are observed with `getfacl -p` and applied with `setfacl` when a desired rule is missing.
- **Tamper-evident audit trail:** separate SQLite audit database with a SHA-256 hash chain (`prev_hash` + `entry_hash`), verifiable via `iamctl audit verify` or the GUI.
- **Host state tracking:** SQLite stores policies, registered hosts, and per-host health (`status` / `last_error`) after diff/test/apply runs.

---

## Architecture

```text
policyd-iam/
├── Cargo.toml                  # workspace (edition 2024, resolver 2)
├── LICENSE                     # Apache-2.0
├── NOTICE
├── README.md
├── install.sh                  # release build + install to prefix
├── .github/workflows/ci.yml    # fmt, clippy -D warnings, tests, release builds
├── policies/
│   └── example-policy.yaml
└── crates/
    ├── iam-core/               # models, validation, diff/plan, PolicyService (no I/O framework deps)
    ├── iam-store/              # SQLite state store + YAML/TOML loader
    ├── iam-transport/          # LocalExecutor + SshExecutor (russh)
    ├── iam-audit/              # SHA-256 hash-chained AuditLog + auth.log / journald parsers
    ├── iam-cli/                # iamctl (clap + anyhow)
    └── iam-gui/                # iam-gui (eframe/egui + anyhow)
```

`PolicyService<E: HostExecutor, S: PolicyStore, A: AuditSink>` in `iam-core` is generic over executor, store, and audit sink. `iamctl` and `iam-gui` construct `PolicyService` with `LocalExecutor` or `SshExecutor`, `SqliteStore`, and `AuditLog`.

Library crates deny `clippy::unwrap_used`, `clippy::expect_used`, and `clippy::panic` (test modules excepted) and use `thiserror`; binaries use `anyhow`.

---

## Safety model

Test in a disposable VM before managing production machines. Built-in protections:

### Break-glass accounts (defense in depth)

Accounts listed in `break_glass_users` (or flagged `break_glass: true`, which must also be listed in `break_glass_users`) are protected at multiple layers:

1. **Validation:** each break-glass user must be defined in `users` with `state: present`.
2. **Desired state & planner:** break-glass `authorized_keys` are never managed, and `plan_changes` never emits `CreateUser`, `UpdateUser`, `RemoveUser`, or `UpdateAuthorizedKeys` for break-glass accounts.
3. **Service pre-check:** non-dry-run `apply` refuses to touch any host where a `break_glass_users` account does not already exist in observed `/etc/passwd`. `policyd-iam` will not create your emergency admin account for you — provision and test it first.
4. **Executor backstop:** both `LocalExecutor` and `SshExecutor` reject plans containing user-mutating or key-mutating actions targeting break-glass users before executing anything, even if called directly.

`diff` still reports drift on break-glass accounts (e.g., a changed shell) so you can see it, but `apply` never acts on it. Emergency access outside policyd-iam (`sudo` rules in non-`managed-*` files, root password, console access) is never modified.

### Sudoers safety

- Managed sudoers files are written **only** to `/etc/sudoers.d/managed-<sanitized-role>`. Existing `/etc/sudoers` and non-`managed-*` files (e.g. `10-installer`, `90-cloud-init`) are never read into diffs, modified, or deleted.
- Filenames must start with `managed-`, contain no `.` or `/` (sudo skips files with dots in their names anyway), and contain only `[A-Za-z0-9_-]`.
- Every write goes to a dot-prefixed temp file in `/etc/sudoers.d/`, sets mode `0440`, runs `visudo -cf <tmp>`, and only on success atomically renames it into place. Temp files are cleaned up on failure.
- Stale `managed-*` files (a role that no longer has sudo or assigned users) are removed **only** through an explicit `RemoveSudoers` plan item (`destructive: true`) and removed via `rm -f` / `remove_file` on validated `managed-*` paths.

### SSH host key verification

- Default policy is `KnownHostsPolicy::Strict` in `SshExecutor::default()`, `iamctl`, and `iam-gui`.
- `Strict` verifies the server's public key against `~/.ssh/known_hosts` (including hashed `|1|` entries) and `/etc/ssh/ssh_known_hosts`, including `[host]:port` entries for non-standard ports.
- Unknown hosts, missing known_hosts files, changed keys (`KeyChanged`), or certificates are **rejected**. There is no silent TOFU.
- Bootstrap escape hatch: pass `--insecure-accept-host-keys` to `iamctl` or enable *"Accept unknown SSH host keys (unsafe)"* in `iam-gui` (`KnownHostsPolicy::AcceptAll`). Use only on trusted networks when first enrolling hosts, then add keys to `known_hosts` (e.g. `ssh-keyscan` verified out-of-band, or `ssh` once to record them).

### Command & file safety

- Local execution uses `tokio::process::Command` with argument vectors — never `sh -c` with interpolated strings.
- Remote SSH commands single-quote every argument (`'...'` with `'\''` escaping) or pass values as positional parameters (`$1`, `$2`) to fixed `sh -c` scripts, and file contents are streamed over SSH channel stdin, never interpolated into command lines.
- Non-root SSH users run privileged commands via `sudo -n` (non-interactive; passwordless sudo or pre-configured credential caching required).
- Local non-dry-run `apply` refuses to run unless:
  - `dry_run_only` is `false`,
  - `root == "/"` (local apply does not support chroot/path-prefix mutation; non-`/` roots are supported for read-only observation and dry-runs),
  - effective UID is `0` (`euid == 0`, checked via `/proc/self`).
- Non-dry-run `apply` requires `confirm: true` (`--confirm` in CLI, confirm checkbox in GUI) **before** any host observation or state change, even when the plan turns out to be empty.
- Unknown `--host` filters or empty target selections fail with `NotFound` instead of silently doing nothing.

---

## Install

### Prerequisites

Build machine:

- Linux and a stable Rust toolchain with edition 2024 support (`rustup` recommended).
- For building `iam-gui` (eframe/winit on Linux), install windowing dev packages. On Debian/Ubuntu:

  ```bash
  sudo apt-get update
  sudo apt-get install -y \
    libgtk-3-dev libxkbcommon-dev libwayland-dev \
    libx11-dev libxext-dev libxrandr-dev libxcb1-dev \
    libxinerama-dev libxcursor-dev libxi-dev libxrender-dev libxfixes-dev
  ```

Target hosts (for real applies):

- standard Linux userland (`useradd`, `usermod`, `userdel`, `groupadd`, `groupmod`, `groupdel`, `gpasswd`, `getent`, `install`, `chown`),
- `visudo` (from `sudo`) and `sudo` (for non-root SSH users),
- `getfacl` / `setfacl` (package `acl` on Debian/Ubuntu/Fedora) if using POSIX ACLs or policies with `acls`,
- an account that already exists for every `break_glass_users` entry, plus SSH public-key auth (`identity_file`) with root or passwordless-sudo privileges.

### Build from source

```bash
git clone <your-fork-or-repo-url> policyd-iam
cd policyd-iam
cargo build --release -p iam-cli -p iam-gui
# CLI only:
cargo build --release -p iam-cli
```

Binaries land in `target/release/iamctl` and `target/release/iam-gui`.

### Convenience installer

`install.sh` builds in release mode and copies binaries with `install -m 0755` (default prefix: `/usr/local/bin` when run as root, `$HOME/.local/bin` otherwise):

```bash
./install.sh --cli-only                  # installs iamctl to ~/.local/bin (or /usr/local/bin as root)
./install.sh --prefix /usr/local/bin     # both iamctl and iam-gui into /usr/local/bin
sudo ./install.sh                        # both binaries to /usr/local/bin
./install.sh --help
```

### Cargo install

```bash
cargo install --path crates/iam-cli
cargo install --path crates/iam-gui
```

---

## Quickstart

### Remote host over SSH

1. **Initialize local state** (creates the SQLite DBs; paths default to XDG data dir):

   ```bash
   iamctl init
   # Default locations:
   #   ~/.local/share/policyd-iam/state.db   (or $XDG_DATA_HOME/policyd-iam/state.db)
   #   ~/.local/share/policyd-iam/audit.db   (or $XDG_DATA_HOME/policyd-iam/audit.db)
   ```

2. **Validate and import a policy:**

   ```bash
   iamctl policy validate ./policies/example-policy.yaml
   iamctl policy import ./policies/example-policy.yaml
   iamctl policy list
   ```

   Importing also registers any hosts listed in the policy's top-level `hosts:` section into the host inventory. The example policy uses placeholder keys, a placeholder break-glass user (`ops-admin`), and hosts `web-1`/`db-1`; edit it to match your environment before applying.

3. **Register a host** (or use one imported from policy `hosts:`):

   ```bash
   iamctl host add \
     --name web-1 \
     --address 10.0.0.10 \
     --port 22 \
     --ssh-user root \
     --identity-file ~/.ssh/id_ed25519 \
     --label env=prod
   iamctl host list
   ```

4. **Test connectivity** (exits non-zero on failure):

   ```bash
   iamctl host test web-1
   # If the host key is not yet in ~/.ssh/known_hosts, Strict mode refuses to connect.
   # Add it to known_hosts first (recommended), or for isolated lab bootstrap only:
   iamctl --insecure-accept-host-keys host test web-1
   ```

5. **Diff and dry-run:**

   ```bash
   iamctl diff --policy demo-policy --host web-1
   iamctl apply --policy demo-policy --host web-1 --dry-run
   ```

6. **Apply:**

   ```bash
   iamctl apply --policy demo-policy --host web-1 --confirm
   ```

7. **Inspect and verify the audit trail:**

   ```bash
   iamctl audit list --limit 50
   iamctl audit verify
   ```

### Local machine (`--local`)

Even with `--local`, commands select targets by host name from the registered host inventory, so register a local host record once (its address/SSH fields are unused by `LocalExecutor`):

```bash
iamctl host add --name localhost --address 127.0.0.1 --ssh-user root

iamctl --local host test localhost
iamctl --local observe --host localhost
iamctl --local diff --policy demo-policy --host localhost
iamctl --local apply --policy demo-policy --host localhost --dry-run

# Real local apply requires root (sudo) AND --confirm:
sudo iamctl --local --db "$HOME/.local/share/policyd-iam/state.db" \
  --audit-db "$HOME/.local/share/policyd-iam/audit.db" \
  apply --policy demo-policy --host localhost --confirm
```

> When running local `diff` / `observe` / `apply --dry-run` without root, `LocalExecutor` skips users' `authorized_keys` files it cannot read (for example `/root/.ssh/authorized_keys`) rather than failing observation; run with `sudo` for complete local observation. Unprivileged non-dry-run local apply is always refused.
>
> Running under `sudo` changes `$HOME`, so pass `--db` / `--audit-db` explicitly (or use `sudo -E` with `XDG_DATA_HOME`) if your DBs were initialized as an unprivileged user.

---

## CLI reference (`iamctl`)

Global options (accepted anywhere on the command line):

| Flag | Default | Description |
| --- | --- | --- |
| `--db <PATH>` | `$XDG_DATA_HOME/policyd-iam/state.db` or `~/.local/share/policyd-iam/state.db` | SQLite state database |
| `--audit-db <PATH>` | `$XDG_DATA_HOME/policyd-iam/audit.db` or `~/.local/share/policyd-iam/audit.db` | SQLite audit chain database |
| `--format <text\|json>` | `text` | Output format |
| `--local` | `false` | Use `LocalExecutor` instead of `SshExecutor` for `host test`, `diff`, `apply`, `observe` |
| `--insecure-accept-host-keys` | `false` | Disable SSH `Strict` host key checking (`AcceptAll`); bootstrap only |

Commands:

```text
iamctl init

iamctl policy validate <path.yaml|toml>
iamctl policy import <path.yaml|toml>
iamctl policy list
iamctl policy show <id-or-name>

iamctl host add --name NAME --address ADDR --ssh-user USER [--port 22] [--identity-file PATH] [--label k=v ...]
iamctl host list
iamctl host test <name>                                  # supports --local

iamctl diff --policy <id-or-name> --host <host-name>     # supports --local
iamctl apply --policy <id-or-name> [--host <name> ...] [--dry-run] [--confirm]
                                                         # omit --host to target all registered hosts

iamctl observe --host <host-name>                        # supports --local

iamctl audit list [--limit 50]
iamctl audit verify
```

Notes:

- `apply` without `--dry-run` and without `--confirm` fails with an error and non-zero exit code.
- `--dry-run` does not require `--confirm` and performs no mutations on hosts; it records an apply report in SQLite and an audit event (`policy.apply.dry_run`, outcome `success`, or `policy.apply` when the plan is empty).
- `policy validate` checks and prints validity without writing to the store; `policy import` validates, stores a new versioned record, registers `policy.hosts`, and writes an audit event.

Exit codes:

- `0` — command succeeded (for `apply`, every targeted host report had an empty `errors` list).
- `1` — runtime/validation/SSH error, `host test` returned non-zero, or one or more `apply` host reports contained `errors` (for example lockout-prevention refusal).
- `2` — `audit verify` found a broken hash chain, or clap rejected CLI arguments.

---

## Desktop GUI (`iam-gui`)

Run:

```bash
iam-gui
```

The GUI uses the same `PolicyService` and default SQLite paths as `iamctl`:

- **Top bar:** state DB path, audit DB path, `Local executor` toggle (on by default for safe local observation/testing), `Accept unknown SSH host keys (unsafe)` checkbox (off by default -> `Strict` known_hosts), and tab selector.
- **Policies:** browse/import YAML or TOML policy files (`rfd` file dialog), list imported versions, and click *Select* to choose the active policy for diff/apply.
- **Hosts:** add or update host records (`name`, `address`, `port`, `ssh_user`, `identity_file`), select a target host, and inspect connection status / last error.
- **Diff / Apply:** enter/select policy name or ID and host name, run *Diff*, or run *Apply* with `Dry-run` (checked by default). The *Apply* button is disabled for non-dry-run until `Confirm apply` is checked. Per-host planned/applied changes and errors are shown inline, and apply errors are also surfaced in the status bar.
- **Audit:** view recent hash-chained audit events (`prev_hash` and `entry_hash` included) and click *Verify Chain* to check integrity.

All service calls run on a background Tokio runtime; results are delivered back to the UI thread over a channel.

---

## Policy format

Full annotated example: [`policies/example-policy.yaml`](policies/example-policy.yaml).

```yaml
meta:
  name: demo-policy
  version: "1"
  description: "Example IAM policy"

# Every entry must exist in users[] with state: present and must already exist on target hosts.
break_glass_users:
  - ops-admin

groups:
  - name: ops
    gid: 2000
    members: [ops-admin]       # must reference users defined in users[] (not state: absent)
    state: present             # present | absent

users:
  - name: ops-admin
    uid: 2000                  # optional, >= 1000, unique; never 0
    primary_group: ops
    groups: [ops]
    shell: /bin/bash
    gecos: "Ops Break Glass"
    state: present
    break_glass: true          # requires listing in break_glass_users too
    ssh_keys:                  # NEVER applied to break-glass accounts
      - name: ops-admin-laptop
        key_type: ssh_ed25519
        public_key: "ssh-ed25519 AAAAC3... ops-admin@example.invalid"

  - name: alice
    uid: 2001
    primary_group: developers
    groups: [developers]
    shell: /bin/bash
    state: present
    break_glass: false
    manage_ssh_keys: false     # see SSH key lifecycle below
    ssh_keys:
      - name: alice-laptop
        key_type: ssh_ed25519  # ssh_ed25519 | ecdsa_sha2_nistp256 | ssh_rsa_sha2512
        public_key: "ssh-ed25519 AAAAC3... alice@example.invalid"

  - name: old-contractor
    state: absent              # removed if present on host (userdel without -r; home kept)
    shell: /usr/sbin/nologin

roles:
  - name: dev-limited
    groups: [developers]       # supplemental groups added to assigned users
    sudo:
      mode: limited            # none | limited | full
      allowed_commands:        # absolute paths only; required non-empty for limited, empty for none/full
        - /usr/bin/systemctl
        - /usr/bin/journalctl
      nopasswd: false
      runas: root

# Maps user name -> role names. Drives role.groups and sudoers rendering.
assignments:
  alice: [dev-limited]

# Registered into host inventory on policy import.
hosts:
  - name: web-1
    address: 10.0.0.10
    port: 22
    ssh_user: root
    identity_file: ~/.ssh/id_ed25519
    labels:
      env: prod

# Optional POSIX ACLs (requires getfacl/setfacl on targets).
acls:
  - path: /srv/app/shared
    group: developers          # exactly one of user OR group (root is forbidden)
    perms: rwx                 # 3 chars matching [r-][w-][x-]
    default_entry: false       # true -> default: ACL entry (d:g:...)
    recursive: false           # true -> setfacl -R; forbidden on critical system paths
```

### Field semantics & edge cases

- **Group membership:** effective membership is the union of `user.groups`, role `groups` from `assignments`, and `group.members` (for present users and present groups). Group members listed in `group.members` must be defined in `users` and not `state: absent`.
- **Group convergence on hosts:** `usermod -G <effective groups>` runs for every created/updated user (so removed memberships are revoked for managed users), and `gpasswd -M <desired members>` runs for planned `CreateGroup`/`UpdateGroup` groups after user creation. Unmanaged groups on the host are never modified.
- **SSH `authorized_keys` lifecycle:**
  - Break-glass users: never touched.
  - Present users with non-empty `ssh_keys`, or `manage_ssh_keys: true`: `authorized_keys` is rewritten to exactly the canonical sorted lines `<type> <base64> iam:<key_name>` (header comment `# Managed by policyd-iam. DO NOT EDIT MANUALLY.`), mode `0600`, `.ssh` directory `0700`, owned by the user. Setting `ssh_keys: []` + `manage_ssh_keys: true` empties the file (revoking all keys).
  - Present users with `ssh_keys: []` and `manage_ssh_keys: false` (default): their `authorized_keys` is left unmanaged. Note that if keys were previously managed and `ssh_keys` is later emptied without setting `manage_ssh_keys: true`, the host is no longer key-managed — set `manage_ssh_keys: true` to revoke.
- **Sudoers naming:** one file `/etc/sudoers.d/managed-<sanitized-role>` is generated per role with `sudo.mode` of `limited` or `full` and at least one assigned present user. Non-alphanumeric characters in the role name (other than `-` and `_`) become `_`.
- **Sudo `limited` commands:** entries are rendered verbatim after validating they are absolute paths — command arguments in `sudoers` have specific syntax, so prefer command paths without arguments unless you know how sudoers argument matching works, and always review `diff` output.
- **POSIX ACLs:** `diff` checks for missing canonical rules (`u:<name>:<perms>`, `g:<name>:<perms>`, optionally prefixed with `d:`) via `getfacl -p`. It never removes extra ACL entries; it only adds missing ones via `setfacl -m <rule> [-R] -- <path>`. Recursive ACLs on `/`, `/bin`, `/boot`, `/dev`, `/etc`, `/lib`, `/lib64`, `/proc`, `/root`, `/run`, `/sbin`, `/sys`, `/usr`, `/var` are rejected at validation time.
- **RSA keys & OpenSSH compatibility:** per the strict allowlist, RSA keys must use the line prefix `rsa-sha2-512` (plain `ssh-rsa` is rejected to prevent SHA-1 signature negotiation). OpenSSH's own `authorized_keys` parser conventionally labels RSA keys `ssh-rsa` while negotiating `rsa-sha2-512` signatures at runtime; if you rely on standard OpenSSH `authorized_keys` RSA lines, prefer `ssh-ed25519` or `ecdsa-sha2-nistp256` keys with policyd-iam.

---

## How apply works

1. Load stored policy by ID or name and re-run `validate_policy` plus break-glass entry checks.
2. Check `--confirm` for non-dry-run runs (fails immediately if missing).
3. Resolve target hosts from inventory (`--host` filters validated; unknown or empty selection errors out).
4. For each target host:
   - Observe `/etc/passwd`, `/etc/group` (plus `/etc/passwd` primary GID resolution), `/etc/sudoers.d/managed-*` (dot-free filenames only), each local user's `~/.ssh/authorized_keys` (paths validated), and `getfacl -p` for every path in `policy.acls`.
   - If non-dry-run: verify every `break_glass_users` account exists on the host; if any is missing, record a failed host report with lockout-prevention errors, audit it, and skip changes on that host.
   - Compute drift and plan via `resolve_desired` / `plan_changes` (break-glass mutations filtered out).
   - Dry-run: record planned changes in the report (`errors` empty) and audit event without executing changes.
   - Real apply: `executor.apply_changes(...)` runs in order:
     1. create/update groups (`groupadd` / `groupmod -g` when GID differs),
     2. create/update users (`useradd -m` / `usermod` and exact supplemental `usermod -G`),
     3. converge group member lists (`gpasswd -M`),
     4. write `authorized_keys` (atomic write, `0600`, `.ssh` `0700`, ownership set),
     5. install sudoers (temp file + `visudo -cf` + atomic rename, `0440`),
     6. apply missing POSIX ACLs (`setfacl -m`),
     7. remove explicit `RemoveSudoers` stale `managed-*` files, then `RemoveUser` (`userdel`, keeping home directories), then `RemoveGroup` (`groupdel`).
   - Update host status (`ok` / `error`, `last_error`) in SQLite and append an audit event with planned/applied/errors counts.

---

## Audit log

`iam-audit` stores events in a dedicated SQLite database (default `audit.db` next to `state.db`).

- Each row contains: `id`, `ts` (RFC 3339), `actor` (`$USER`/`$LOGNAME` or `unknown`), `action` (e.g. `policy.import`, `host.upsert`, `host.test`, `policy.apply`), `target`, `outcome`, `details_json`, `prev_hash`, `entry_hash`.
- `entry_hash` is the lowercase hex `SHA-256` of `prev_hash`, `ts`, `actor`, `action`, `target`, `outcome`, and `details_json` joined by `\n` bytes. The first record's `prev_hash` is the literal string `"GENESIS"`.
- Appends and chain verification run inside a mutex-protected SQLite connection; `verify_chain()` walks rows in ascending `id` order, checking that each row's `prev_hash` equals the previous row's `entry_hash` (starting from `"GENESIS"`) and that every `entry_hash` recomputes correctly. Any altered, deleted, or reordered row fails verification.

`iam-audit` also exposes best-effort text parsers for classic `/var/log/auth.log` lines and JSON lines from `journalctl -o json` (for external log ingestion tooling).

---

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
cargo build --release -p iam-cli -p iam-gui
```

CI (`.github/workflows/ci.yml`) runs the same checks on `ubuntu-latest`, installing GUI build libraries and `acl`.

Conventions:

- Library crates (`iam-core`, `iam-store`, `iam-transport`, `iam-audit`) use `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` and `thiserror`.
- Binaries (`iam-cli`, `iam-gui`) use `anyhow`.
- Business logic belongs in `iam-core::PolicyService`, never in `iam-cli` or `iam-gui`.

---

## Scope & limitations

- **Single process / local SQLite:** state and audit DBs live on the machine running `iamctl`/`iam-gui` (they are not replicated between operators; put policies in git as the shared source of truth). SQLite uses a `Mutex` per open handle; avoid pointing many concurrent CLI processes at the same DB without WAL/busy-timeout tuning.
- **Host applies are not transactional:** changes execute sequentially per host; if a later step fails (for example an ACL path does not exist or `gpasswd` fails), earlier steps on that host remain applied. The failed run's report records `applied: []` plus `errors`, so always re-run `diff` or `--dry-run` to inspect actual host state after a failure and converge.
- **Host selection is global for a run:** `iamctl apply --policy ...` without `--host` applies to all registered hosts, including hosts imported from `policy.hosts`. Always pass `--host` (or `--dry-run` first) when you only want to target specific machines.
- **Additive ACL model:** missing ACL rules are added; unmanaged ACL entries on files are not stripped.
- **No home deletion:** `userdel` is run without `-r` so home directories are retained for forensics/recovery; remove them manually when appropriate.
- **POSIX baseline:** targets are assumed to be Linux with shadow-utils (`useradd`, `usermod`, etc.), `sudo`/`visudo`, and (optionally) `acl`.
- **Known_hosts override file:** `SshExecutor` has a programmatic `known_hosts_file` field (mainly for tests/custom embedders); `iamctl` and `iam-gui` use default `~/.ssh/known_hosts` and `/etc/ssh/ssh_known_hosts`.

---

## License

Licensed under the **Apache License, Version 2.0**. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).