use wifit3_types::AccessPoint;

use crate::ctx::Ctx;
use crate::events::{Event, Key, Navigation};
use crate::modal::ModalOutcome;
use crate::runtime::ControlFlow;
use crate::screen::{Screen, ScreenError, ScreenSnapshot, unbind_screen_keys};
use crate::screens::campaign::Campaign;

use super::super::focus_workspace::FocusWorkspace;
use super::helpers::{BINDINGS, MODAL_ID};
use crate::screens::focus_view;

#[derive(Debug, Clone, Default)]
pub struct FocusScreen {
    pub(crate) target: Option<AccessPoint>,
    pub(crate) device_channel: Option<u8>,
    pub(crate) silenced: bool,
    pub(crate) active: Option<Campaign>,
    pub(crate) pending: Option<Campaign>,
    pub(crate) status: String,
    pub(crate) workspace: FocusWorkspace,
    /// Injected clock for time-derived guards (baseline `time.time()`);
    /// models never read the wall clock themselves.
    now: f64,
}

impl FocusScreen {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_target(&mut self, target: Option<AccessPoint>) {
        self.target = target;
        self.silenced = false;
        self.active = None;
        self.pending = None;
        self.status = match &self.target {
            Some(ap) => format!("target {}", ap.bssid),
            None => "no target selected".to_string(),
        };
        self.workspace.set_target(self.target.as_ref(), None);
    }

    pub fn set_device_channel(&mut self, channel: Option<u8>) {
        self.device_channel = channel;
    }

    /// Inject the current clock reading (epoch seconds) for the DFS-silence
    /// guard in `blocked_reason`.
    pub fn set_now(&mut self, now: f64) {
        self.now = now;
    }

    pub fn set_silenced(&mut self, silenced: bool) {
        self.silenced = silenced;
    }

    pub fn target(&self) -> Option<&AccessPoint> {
        self.target.as_ref()
    }

    pub fn is_silenced(&self) -> bool {
        self.silenced
    }

    pub fn active_campaign(&self) -> Option<Campaign> {
        self.active
    }

    pub fn pending_campaign(&self) -> Option<Campaign> {
        self.pending
    }

    pub fn status(&self) -> &str {
        &self.status
    }

    pub fn workspace(&self) -> &FocusWorkspace {
        &self.workspace
    }

    pub fn workspace_mut(&mut self) -> &mut FocusWorkspace {
        &mut self.workspace
    }

    pub fn visible_campaigns(&self) -> Vec<Campaign> {
        focus_view::visible_campaigns(self.target.as_ref())
    }

    pub fn blocked_reason(&self, campaign: Campaign) -> Option<String> {
        focus_view::blocked_reason(
            self.target.as_ref(),
            self.silenced,
            self.active,
            self.device_channel,
            campaign,
            self.now,
        )
    }
}

impl Screen for FocusScreen {
    fn id(&self) -> &'static str {
        "focus"
    }

    fn bindings(&self) -> &'static [(Key, &'static str)] {
        BINDINGS
    }

    fn unmount(&mut self, ctx: &mut Ctx<'_>) -> Result<(), ScreenError> {
        unbind_screen_keys(ctx, self.id(), BINDINGS);
        if self.pending.take().is_some() {
            Self::unbind_modal_keys(ctx);
            ctx.pop_modal();
        }
        self.target = None;
        self.silenced = false;
        self.active = None;
        self.status.clear();
        self.workspace = FocusWorkspace::default();
        self.workspace.set_target(None, None);
        Ok(())
    }

    fn handle(&mut self, ctx: &mut Ctx<'_>, event: Event) -> Result<ControlFlow, ScreenError> {
        match event {
            Event::ModalResult { modal, outcome } => {
                self.handle_modal_result(ctx, modal, outcome);
            }
            Event::Action(action) => match action.as_str() {
                "focus:back" => {
                    ctx.navigate(Navigation::Pop)
                        .map_err(|error| ScreenError::failed(self.id(), error.to_string()))?;
                }
                "focus:toggle-silence" => {
                    self.silenced = !self.silenced;
                    self.status = if self.silenced {
                        "silenced".to_string()
                    } else {
                        "unsilenced".to_string()
                    };
                }
                "focus:confirm" => {
                    if let Some(campaign) = self.pending {
                        ctx.dismiss_modal(
                            MODAL_ID,
                            ModalOutcome::Submitted(campaign.id().to_string()),
                        )
                        .map_err(|error| ScreenError::failed(self.id(), error.to_string()))?;
                        self.status = "confirmation submitted".to_string();
                    }
                }
                "focus:cancel" => {
                    if self.pending.is_some() {
                        ctx.dismiss_modal(MODAL_ID, ModalOutcome::Cancelled)
                            .map_err(|error| ScreenError::failed(self.id(), error.to_string()))?;
                        self.status = "cancellation submitted".to_string();
                    }
                }
                other => {
                    if let Some(id) = other.strip_prefix("focus:campaign:") {
                        if let Some(campaign) = Campaign::from_id(id) {
                            return self.activate_campaign(ctx, campaign);
                        }
                    }
                }
            },
            _ => {}
        }
        Ok(ControlFlow::Continue)
    }

    fn snapshot(&self) -> ScreenSnapshot {
        focus_view::snapshot(self)
    }
}

// helper methods are inherent on FocusScreen via the helpers module.
