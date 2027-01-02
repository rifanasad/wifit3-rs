#[derive(Debug, Clone, PartialEq)]
pub struct SetupError {
    pub title: String,
    pub message: String,
    pub action: Option<String>,
    pub details: Option<String>,
}

impl SetupError {
    pub fn new(title: impl Into<String>, message: impl Into<String>) -> Self {
        Self { title: title.into(), message: message.into(), action: None, details: None }
    }
    pub fn with_action(mut self, action: impl Into<String>) -> Self {
        self.action = Some(action.into());
        self
    }
    pub fn with_details(mut self, details: impl Into<String>) -> Self {
        self.details = Some(details.into());
        self
    }

    pub fn lines(&self) -> Vec<String> {
        let mut v = vec![self.title.clone(), self.message.clone()];
        if let Some(a) = &self.action {
            v.push(a.clone());
        }
        if let Some(d) = &self.details {
            v.push(d.clone());
        }
        v
    }

    pub fn dismiss(&self) -> Option<()> {
        None
    }
}
