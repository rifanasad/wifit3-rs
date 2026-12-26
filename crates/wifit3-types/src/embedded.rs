/// Metadata and byte slice for one asset compiled into the executable.
#[derive(Debug, Clone, Copy)]
pub struct EmbeddedAsset {
    /// Stable identifier, e.g. `fw:rt2870.bin`, `data:oui-vendors.tsv`.
    pub id: &'static str,
    /// Asset category: `firmware`, `chip-data`, `license-text`, `ui-asset`,
    /// `dataset` or `helper-binary`.
    pub kind: &'static str,
    /// Repository-relative path under `assets/`.
    pub path: &'static str,
    /// Lowercase hex SHA-256 of the embedded bytes.
    pub sha256: &'static str,
    /// Byte length of the embedded slice.
    pub size: usize,
    /// Governing licence identifier or short statement.
    pub license: &'static str,
    /// Drivers/modules that consume this asset.
    pub consumers: &'static [&'static str],
    /// The embedded payload.
    pub bytes: &'static [u8],
}
