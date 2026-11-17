//! Build identity, shown in logs, facts and the User-Agent.

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GIT_SHA: &str = env!("DP_GIT_SHA");

pub fn long() -> String {
    format!("{VERSION} ({GIT_SHA})")
}

pub fn user_agent() -> String {
    format!("distroproof-agent/{VERSION}+{GIT_SHA}")
}
