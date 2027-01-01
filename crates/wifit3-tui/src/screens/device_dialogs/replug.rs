#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplugPhase {
    Unplug,
    Replug,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplugOutcome {
    Replugged,
    Skip,
    Timeout,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replug {
    pub name: String,
    pub phase: ReplugPhase,
    done: bool,
}

impl Replug {
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into(), phase: ReplugPhase::Unplug, done: false }
    }
    pub fn unplug_done(&mut self) -> Option<ReplugOutcome> {
        if self.done {
            return None;
        }
        self.phase = ReplugPhase::Replug;
        None
    }
    pub fn replug_done(&mut self, present: bool) -> ReplugOutcome {
        self.done = true;
        if present { ReplugOutcome::Replugged } else { ReplugOutcome::Timeout }
    }
    pub fn skip(&mut self) -> ReplugOutcome {
        self.done = true;
        ReplugOutcome::Skip
    }
    pub fn timeout(&mut self) -> ReplugOutcome {
        self.done = true;
        ReplugOutcome::Timeout
    }
    pub fn is_done(&self) -> bool {
        self.done
    }
}
