//! Bounded notification queue with priority and expiry (plan §28.1: toasts).

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ToastLevel {
    Info,
    Success,
    Warning,
    Error,
}

impl ToastLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Success => "success",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toast {
    pub id: u64,
    pub level: ToastLevel,
    pub message: String,
    /// Tick deadline (inclusive); `None` never expires.
    pub expires_at: Option<u64>,
}

/// Fixed-capacity toast queue. When full, the lowest-priority (then oldest)
/// entry is evicted, so important notifications survive noisy info bursts.
#[derive(Debug, Clone)]
pub struct ToastQueue {
    capacity: usize,
    next_id: u64,
    items: Vec<Toast>,
}

impl ToastQueue {
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "toast capacity must be greater than zero");
        Self { capacity, next_id: 1, items: Vec::new() }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn items(&self) -> &[Toast] {
        &self.items
    }

    /// Enqueue a toast. Returns its id; if the queue is full and the incoming
    /// toast has the lowest priority it is immediately dropped.
    pub fn push(
        &mut self,
        level: ToastLevel,
        message: impl Into<String>,
        expires_at: Option<u64>,
    ) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.items.push(Toast { id, level, message: message.into(), expires_at });
        while self.items.len() > self.capacity {
            let victim = self
                .items
                .iter()
                .enumerate()
                .min_by_key(|(_, toast)| (toast.level, toast.id))
                .map(|(index, _)| index)
                .unwrap_or(0);
            self.items.remove(victim);
        }
        id
    }

    /// Remove toasts whose deadline is at or before `now_tick`.
    pub fn expire(&mut self, now_tick: u64) {
        self.items.retain(|toast| toast.expires_at.is_none_or(|deadline| now_tick < deadline));
    }

    pub fn contains(&self, id: u64) -> bool {
        self.items.iter().any(|toast| toast.id == id)
    }

    /// Plain-text snapshot lines in queue order.
    pub fn snapshot_lines(&self) -> Vec<String> {
        self.items
            .iter()
            .map(|toast| format!("[{}] {}", toast.level.label(), toast.message))
            .collect()
    }
}
