//! Deterministic ports of the `scripts/generators/` maintainer tools.
//!
//! Each module is a pure library surface: feed text in, deterministic
//! structures out. The Python originals download their feeds inside `main()`;
//! here callers pass the text (a separate path-reading helper may read files),
//! so the crates stay offline and testable without network.

pub mod fingerprint_vendors;
pub mod scan_rules;
pub mod suffix_strip;
pub mod wps_pindb;

/// Errors the generator ports can surface.
#[derive(Debug, thiserror::Error)]
pub enum GeneratorError {
    /// A `manuf` prefix field declares a `/N` width that is not an integer.
    /// The Python original crashes with an uncaught `ValueError` here; the
    /// port reports it as a typed error instead.
    #[error("manuf prefix field {field:?} declares a non-integer bit width")]
    MalformedBitWidth { field: String },
}
