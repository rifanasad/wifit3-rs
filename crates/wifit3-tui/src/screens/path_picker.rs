//! Headless path picker and PathInput (`ui/path_picker.py`).
//!
//! Filesystem access goes through [`PathFs`]: [`RealPathFs`] wraps `std::fs`,
//! tests pass deterministic doubles. Globbing supports `*`/`?` in the final
//! path segment only (typed difference: no recursive `**`).

mod fs;
mod input;
mod modal;
mod paths;

pub use fs::*;
pub use input::*;
pub use modal::*;
pub use paths::*;

#[cfg(test)]
#[path = "path_picker_tests.rs"]
mod tests;
