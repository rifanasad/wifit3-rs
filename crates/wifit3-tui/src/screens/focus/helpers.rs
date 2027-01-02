use crate::ctx::Ctx;
use crate::events::Key;
use crate::modal::ModalOutcome;
use crate::runtime::ControlFlow;
use crate::screen::ScreenError;
use crate::screens::campaign::Campaign;

use super::screen::FocusScreen;

pub(crate) const MODAL_ID: &str = "focus-confirm";

pub(crate) const BINDINGS: &[(Key, &str)] = &[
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
    // Log-widgets surface (increment 8): selection + copy, handled at the app
    // level (app::log_actions) before screen dispatch.
    (Key::Char('v'), "focus:log:select-start"),
    (Key::Char('j'), "focus:log:down"),
    (Key::Char('k'), "focus:log:up"),
    (Key::Char('y'), "focus:log:copy"),
];

pub(crate) const MODAL_BINDINGS: &[(Key, &str)] = &[
    (Key::Char('y'), "focus:confirm"),
    (Key::Char('n'), "focus:cancel"),
    (Key::Esc, "focus:cancel"),
];

impl FocusScreen {
    pub(crate) fn bind_modal_keys(ctx: &mut Ctx<'_>) -> Result<(), ScreenError> {
        for &(key, action) in MODAL_BINDINGS {
            ctx.bind_key(key, Some(MODAL_ID), action).map_err(|error| {
                ScreenError::failed("focus", format!("bind modal {key:?}: {error}"))
            })?;
        }
        Ok(())
    }

    pub(crate) fn unbind_modal_keys(ctx: &mut Ctx<'_>) {
        for &(key, _) in MODAL_BINDINGS {
            ctx.unbind_key(key, Some(MODAL_ID));
        }
    }

    pub(crate) fn activate_campaign(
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

    pub(crate) fn handle_modal_result(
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
