//! Headless path picker and PathInput (`ui/path_picker.py`).
//!
//! Filesystem access goes through [`PathFs`]: [`RealPathFs`] wraps `std::fs`,
//! tests pass deterministic doubles. Globbing supports `*`/`?` in the final
//! path segment only (typed difference: no recursive `**`).

mod baris1;
mod baris2;
mod baris3;
mod baris4;

pub use baris1::*;
pub use baris2::*;
pub use baris3::*;
pub use baris4::*;

#[cfg(test)]
#[path = "path_picker_tests.rs"]
mod tests;
