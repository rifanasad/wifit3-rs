//! Build and provenance reporting used by maintainer commands and `--smoke`.
//!
//! The baseline's 205 maintainer scripts plus the 36 LIVE-only scripts tracked by
//! the pinned overlay are inventoried in `migration/developer-tools.csv`; this
//! crate is where their Rust replacements land from Phase 12 onward. Phase 1
//! exposes the build identity that release provenance and the smoke self-test
//! report.

pub mod porting;

pub mod generators;

pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Build identity compiled into the executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildInfo {
    pub package: &'static str,
    pub version: &'static str,
    pub target_os: &'static str,
    pub target_arch: &'static str,
    pub target_family: &'static str,
    pub debug_assertions: bool,
}

pub const fn build_info() -> BuildInfo {
    BuildInfo {
        package: env!("CARGO_PKG_NAME"),
        version: env!("CARGO_PKG_VERSION"),
        target_os: std::env::consts::OS,
        target_arch: std::env::consts::ARCH,
        target_family: std::env::consts::FAMILY,
        debug_assertions: cfg!(debug_assertions),
    }
}

/// Version banner in the contract shape `wifit3 <version>` for a given package
/// name and version.
pub fn version_banner(package: &str, version: &str) -> String {
    format!("{package} {version}")
}

/// Target summary (`arch/os`) for provenance reports.
pub fn target_summary() -> String {
    let info = build_info();
    format!("{}/{}", info.target_arch, info.target_os)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_identity_matches_workspace_version() {
        let info = build_info();
        assert_eq!(info.package, "wifit3-devtools");
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        assert!(!info.target_os.is_empty());
        assert!(!info.target_arch.is_empty());
        assert!(!info.target_family.is_empty());
        assert_eq!(version_banner("wifit3", info.version), format!("wifit3 {}", info.version));
        assert_eq!(target_summary(), format!("{}/{}", info.target_arch, info.target_os));
    }
}
