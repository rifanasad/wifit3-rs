//! New-device prompt: a supported card was plugged in mid-session; offer to
//! bring it up and merge it into the pool. Yes brings it up, No/Escape declines.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDevice {
    pub description: String,
}

impl NewDevice {
    pub const TITLE: &'static str = "A new wireless device was detected";
    pub const PROMPT: &'static str = "Do you want to bring up this device?";

    pub fn new(description: impl Into<String>) -> Self {
        Self { description: description.into() }
    }

    pub fn title(&self) -> &'static str {
        Self::TITLE
    }

    pub fn prompt(&self) -> &'static str {
        Self::PROMPT
    }

    /// Yes/No decision; the baseline dismisses with `true` (bring it up) or
    /// `false` (leave it). Escape routes through [`NewDevice::decline`].
    pub fn decide(&self, bring_up: bool) -> bool {
        bring_up
    }

    pub fn decline(&self) -> bool {
        false
    }
}
