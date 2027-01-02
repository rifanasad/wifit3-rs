use crate::ctx::Ctx;
use crate::events::Event;

use super::{AppRuntime, Backend, ControlFlow, EventHandler, RuntimeError, StepStatus};

impl<H: EventHandler> AppRuntime<H> {
    pub(super) fn quit_frame(
        &mut self,
        backend: &mut dyn Backend,
    ) -> Result<StepStatus, RuntimeError> {
        self.cancel_in_flight()?;
        self.shutdown_screens()?;
        self.present(backend)?;
        Ok(StepStatus::Quit)
    }

    /// Notify the handler to cancel in-flight work, then close any open modals
    /// and restore the focus trap for whatever remains.
    fn cancel_in_flight(&mut self) -> Result<(), RuntimeError> {
        {
            let Self { handler, router, modals, focus, keys, theme, .. } = self;
            let mut ctx = Ctx { router, modals, focus, keys, theme };
            handler.on_shutdown(&mut ctx)?;
        }
        while let Some((_, invoker)) = self.modals.pop_with_invoker() {
            self.focus.end_modal(invoker.as_deref(), self.modals.top());
        }
        Ok(())
    }

    /// Deliver all queued modal results; each becomes a `ModalResult` event and
    /// removes its modal, restoring focus to the modal's invoker.
    pub(super) fn poll_modals(&mut self) -> Result<ControlFlow, RuntimeError> {
        let mut flow = ControlFlow::Continue;
        while let Some(delivery) = self.modals.poll_results() {
            self.focus.end_modal(delivery.invoker.as_deref(), self.modals.top());
            if self
                .dispatch(Event::ModalResult { modal: delivery.modal, outcome: delivery.outcome })?
                == ControlFlow::Quit
            {
                flow = ControlFlow::Quit;
                break;
            }
        }
        Ok(flow)
    }

    pub(super) fn present(&mut self, backend: &mut dyn Backend) -> Result<(), RuntimeError> {
        let view = self.view();
        backend.present(&view)?;
        self.present_count += 1;
        Ok(())
    }
}
