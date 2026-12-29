#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod diff;
pub mod error;
pub mod model;
pub mod service;
pub mod validation;

pub use error::{IamError, Result};
pub use model::*;
pub use service::{ApplyOptions, ApplyReport, DriftReport, PolicyService, ServiceContext};
