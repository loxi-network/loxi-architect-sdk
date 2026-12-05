#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Unauthorized,
    Stale,
    Conflict,
    Replay,
    Unavailable,
    Unsupported,
    Limit,
    Correlation,
    Uncertain,
    Core(loxi_core::Error),
}
impl From<loxi_core::Error> for Error {
    fn from(e: loxi_core::Error) -> Self {
        Self::Core(e)
    }
}
pub type Result<T> = std::result::Result<T, Error>;
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::Invalid => "invalid",
                Self::Unauthorized => "unauthorized",
                Self::Stale => "stale",
                Self::Conflict => "conflict",
                Self::Replay => "replay",
                Self::Unavailable => "unavailable",
                Self::Unsupported => "unsupported",
                Self::Limit => "limit",
                Self::Correlation => "correlation",
                Self::Uncertain => "uncertain",
                Self::Core(_) => "core_invalid",
            }
        )
    }
}
impl std::error::Error for Error {}
