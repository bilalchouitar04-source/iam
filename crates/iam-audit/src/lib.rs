#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod hashchain;
pub mod parser;

pub use hashchain::AuditLog;
pub use parser::{AuthEvent, parse_auth_log_line, parse_journald_json_line};
