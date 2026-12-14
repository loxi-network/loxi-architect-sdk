#![forbid(unsafe_code)]
mod architect;
mod data;
mod error;
mod projection;
pub use architect::*;
pub use data::*;
pub use error::{Error, Result};
pub use loxi_core as core;
pub use projection::{ArgsProjection, BoundedJsonObject};
