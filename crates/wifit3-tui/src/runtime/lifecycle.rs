use crate::ctx::Ctx;
use crate::screen::ScreenTransition;

use super::{AppRuntime, EventHandler, RuntimeError};

impl<H: EventHandler> AppRuntime<H> {
    /// Mount/unmount screens so `mounted` catches up with the router stack.
    pub(super) fn reconcile_screens(&mut self) -> Result<(), RuntimeError> {
        let next = self.router.stack().to_vec();
        let transition = ScreenTransition::between(&self.mounted, &next);
        if transition.is_empty() {
            return Ok(());
        }
        for screen in transition.unmount {
            let Self { handler, router, modals, focus, keys, theme, .. } = self;
            let mut ctx = Ctx { router, modals, focus, keys, theme };
            handler.on_screen_unmount(&mut ctx, screen)?;
        }
        for screen in transition.mount {
            let Self { handler, router, modals, focus, keys, theme, .. } = self;
            let mut ctx = Ctx { router, modals, focus, keys, theme };
            handler.on_screen_mount(&mut ctx, screen)?;
        }
        self.mounted = next;
        Ok(())
    }

    /// Unmount every mounted screen top-down (runtime shutdown).
    pub(super) fn shutdown_screens(&mut self) -> Result<(), RuntimeError> {
        let mounted = std::mem::take(&mut self.mounted);
        for screen in mounted.into_iter().rev() {
            let Self { handler, router, modals, focus, keys, theme, .. } = self;
            let mut ctx = Ctx { router, modals, focus, keys, theme };
            handler.on_screen_unmount(&mut ctx, screen)?;
        }
        Ok(())
    }
}
