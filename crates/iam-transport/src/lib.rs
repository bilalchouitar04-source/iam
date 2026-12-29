#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod local;
pub mod ssh;
pub mod util;

pub use local::LocalExecutor;
pub use ssh::{KnownHostsPolicy, SshExecutor};
