use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthEvent {
    pub ts: Option<DateTime<Utc>>,
    pub host: Option<String>,
    pub program: Option<String>,
    pub message: String,
    pub user: Option<String>,
    pub source_ip: Option<String>,
    pub outcome: Option<String>,
}

/// Parse a classic syslog auth.log line (best-effort).
/// Example: "Mar 18 10:22:01 host sshd[123]: Failed password for invalid user bob from 1.2.3.4 port 22 ssh2"
pub fn parse_auth_log_line(line: &str) -> Option<AuthEvent> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    // Very small best-effort parser: split timestamp (3 fields) + host + program: message
    let parts: Vec<&str> = line.splitn(4, ' ').collect();
    if parts.len() < 4 {
        return None;
    }
    let host_and_rest = parts[3];
    let mut hr = host_and_rest.splitn(2, ' ');
    let host = hr.next().map(|s| s.to_string());
    let rest = hr.next()?.trim();
    let (program, message) = if let Some((p, m)) = rest.splitn(2, ':').collect_tuple2() {
        (Some(p.trim().to_string()), m.trim().to_string())
    } else {
        (None, rest.to_string())
    };

    let user = extract_token_after(&message, "for invalid user ")
        .or_else(|| extract_token_after(&message, "for user "))
        .or_else(|| extract_token_after(&message, "for "));
    let source_ip = extract_token_after(&message, "from ");
    let outcome =
        if message.contains("Failed password") || message.contains("authentication failure") {
            Some("failure".to_string())
        } else if message.contains("Accepted ") || message.contains("session opened") {
            Some("success".to_string())
        } else {
            None
        };

    // Timestamp without year is ambiguous; leave None rather than guessing wrong.
    Some(AuthEvent {
        ts: None,
        host,
        program,
        message,
        user,
        source_ip,
        outcome,
    })
}

/// Parse a journald JSON line (journalctl -o json) best-effort.
pub fn parse_journald_json_line(line: &str) -> Option<AuthEvent> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let message = v.get("MESSAGE").and_then(|x| x.as_str())?.to_string();
    let host = v
        .get("_HOSTNAME")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string());
    let program = v
        .get("SYSLOG_IDENTIFIER")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .or_else(|| {
            v.get("_COMM")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
        });
    let ts = v
        .get("__REALTIME_TIMESTAMP")
        .and_then(|x| x.as_str())
        .and_then(|s| s.parse::<i64>().ok())
        .and_then(|usec| {
            DateTime::<Utc>::from_timestamp(usec / 1_000_000, ((usec % 1_000_000) * 1000) as u32)
        });
    let user = extract_token_after(&message, "for invalid user ")
        .or_else(|| extract_token_after(&message, "for user "))
        .or_else(|| extract_token_after(&message, "for "));
    let source_ip = extract_token_after(&message, "from ");
    let outcome = if message.contains("Failed") {
        Some("failure".into())
    } else if message.contains("Accepted") || message.contains("session opened") {
        Some("success".into())
    } else {
        None
    };
    Some(AuthEvent {
        ts,
        host,
        program,
        message,
        user,
        source_ip,
        outcome,
    })
}

fn extract_token_after(message: &str, needle: &str) -> Option<String> {
    let idx = message.find(needle)?;
    let rest = &message[idx + needle.len()..];
    let token = rest
        .split_whitespace()
        .next()?
        .trim_matches(|c: char| c == ',' || c == ';');
    if token.is_empty() {
        None
    } else {
        Some(token.to_string())
    }
}

// Small helper to avoid extra itertools dep.
trait CollectTuple2<A> {
    fn collect_tuple2(self) -> Option<(A, A)>;
}
impl<I, A> CollectTuple2<A> for I
where
    I: Iterator<Item = A>,
{
    fn collect_tuple2(mut self) -> Option<(A, A)> {
        let a = self.next()?;
        let b = self.next()?;
        Some((a, b))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn parses_auth_log_failure() {
        let line = "Mar 18 10:22:01 host1 sshd[123]: Failed password for invalid user bob from 1.2.3.4 port 22 ssh2";
        let ev = parse_auth_log_line(line).unwrap();
        assert_eq!(ev.user.as_deref(), Some("bob"));
        assert_eq!(ev.source_ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(ev.outcome.as_deref(), Some("failure"));
    }

    #[test]
    fn parses_journald_json() {
        let line = r#"{"MESSAGE":"Accepted publickey for alice from 10.0.0.1 port 22 ssh2","_HOSTNAME":"host1","SYSLOG_IDENTIFIER":"sshd","__REALTIME_TIMESTAMP":"1710000000000000"}"#;
        let ev = parse_journald_json_line(line).unwrap();
        assert_eq!(ev.user.as_deref(), Some("alice"));
        assert_eq!(ev.outcome.as_deref(), Some("success"));
        assert!(ev.ts.is_some());
    }
}
