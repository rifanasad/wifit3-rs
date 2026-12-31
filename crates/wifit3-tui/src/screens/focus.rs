//! Headless Focus screen controller: target AP, campaign eligibility, confirm modal.

use wifit3_types::AccessPoint;

use crate::ctx::Ctx;
use crate::events::{Event, Key, Navigation};
use crate::modal::ModalOutcome;
use crate::runtime::ControlFlow;
use crate::screen::{Screen, ScreenError, ScreenSnapshot, unbind_screen_keys};
use crate::screens::campaign::Campaign;

use super::focus_view;
use super::focus_workspace::FocusWorkspace;

const MODAL_ID: &str = "focus-confirm";

const BINDINGS: &[(Key, &str)] = &[
    (Key::Esc, "focus:back"),
    (Key::Char('s'), "focus:toggle-silence"),
    (Key::Char('r'), "focus:campaign:wep"),
    (Key::Char('D'), "focus:campaign:deauth"),
    (Key::Char('p'), "focus:campaign:pmkid"),
    (Key::Char('i'), "focus:campaign:wps-pin"),
    (Key::Char('w'), "focus:campaign:wps-pbc"),
    (Key::Char('e'), "focus:campaign:eviltwin"),
    (Key::Char('E'), "focus:campaign:enterprise"),
    (Key::Char('o'), "focus:campaign:portal"),
    (Key::Char('h'), "focus:campaign:decloak"),
];

const MODAL_BINDINGS: &[(Key, &str)] = &[
    (Key::Char('y'), "focus:confirm"),
    (Key::Char('n'), "focus:cancel"),
    (Key::Esc, "focus:cancel"),
];

#[derive(Debug, Clone, Default)]
pub struct FocusScreen {
    target: Option<AccessPoint>,
    device_channel: Option<u8>,
    silenced: bool,
    active: Option<Campaign>,
    pending: Option<Campaign>,
    status: String,
    workspace: FocusWorkspace,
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

    /// Sub-component workspace (endpoints, clients, dashboard, log, picker,
    /// campaign controls and modal slots) bound to the current target.
    pub fn workspace(&self) -> &FocusWorkspace {
        &self.workspace
    }

    pub fn workspace_mut(&mut self) -> &mut FocusWorkspace {
        &mut self.workspace
    }

    /// Campaigns rendered for the current target, in baseline button order.
    pub fn visible_campaigns(&self) -> Vec<Campaign> {
        focus_view::visible_campaigns(self.target.as_ref())
    }

    /// Why `campaign` is disabled right now, or `None` when it may start.
    pub fn blocked_reason(&self, campaign: Campaign) -> Option<String> {
        focus_view::blocked_reason(
            self.target.as_ref(),
            self.silenced,
            self.active,
            self.device_channel,
            campaign,
        )
    }

    fn bind_modal_keys(ctx: &mut Ctx<'_>) -> Result<(), ScreenError> {
        for &(key, action) in MODAL_BINDINGS {
            ctx.bind_key(key, Some(MODAL_ID), action).map_err(|error| {
                ScreenError::failed("focus", format!("bind modal {key:?}: {error}"))
            })?;
        }
        Ok(())
    }

    fn unbind_modal_keys(ctx: &mut Ctx<'_>) {
        for &(key, _) in MODAL_BINDINGS {
            ctx.unbind_key(key, Some(MODAL_ID));
        }
    }

    fn activate_campaign(
        &mut self,
        ctx: &mut Ctx<'_>,
        campaign: Campaign,
    ) -> Result<ControlFlow, ScreenError> {
        if self.target.is_none() {
            self.status = "no target selected".to_string();
            return Ok(ControlFlow::Continue);
        }
        if self.active == Some(campaign) {
            self.active = None;
            self.status = format!("stopped {}", campaign.label());
            return Ok(ControlFlow::Continue);
        }
        if let Some(reason) = self.blocked_reason(campaign) {
            self.status = format!("blocked: {reason}");
            return Ok(ControlFlow::Continue);
        }
        if self.pending.is_some() {
            self.status = "confirmation already open".to_string();
            return Ok(ControlFlow::Continue);
        }
        self.pending = Some(campaign);
        if let Err(error) = ctx.push_modal(MODAL_ID) {
            self.pending = None;
            return Err(ScreenError::failed("focus", error.to_string()));
        }
        if let Err(error) = Self::bind_modal_keys(ctx) {
            ctx.pop_modal();
            self.pending = None;
            return Err(error);
        }
        self.status = format!("confirm {}", campaign.label());
        Ok(ControlFlow::Continue)
    }

    fn handle_modal_result(
        &mut self,
        ctx: &mut Ctx<'_>,
        modal: &'static str,
        outcome: ModalOutcome,
    ) {
        if modal != MODAL_ID {
            return;
        }
        Self::unbind_modal_keys(ctx);
        let pending = self.pending.take();
        match outcome {
            ModalOutcome::Submitted(name) => match (pending, Campaign::from_id(&name)) {
                (Some(expected), Some(campaign)) if expected == campaign => {
                    self.active = Some(campaign);
                    self.status = format!("started {}", campaign.label());
                }
                _ => self.status = "unknown confirmation".to_string(),
            },
            ModalOutcome::Cancelled => {
                self.status = match pending {
                    Some(campaign) => format!("cancelled {}", campaign.label()),
                    None => "cancelled".to_string(),
                };
            }
            ModalOutcome::Failed { message } => self.status = format!("failed: {message}"),
        }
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
