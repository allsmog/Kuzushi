//! An external Unix signal can arrive even when raw mode suppresses terminal
//! key signals. Keep terminal I/O out of the handler. The event loop checks
//! the flag between bounded waits and drops TerminalSession on its own thread.
#[derive(Default)]
pub(crate) struct Interrupt {
    #[cfg(unix)]
    pending: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(unix)]
    hooks: Vec<signal_hook::SigId>,
}

impl Interrupt {
    #[cfg(unix)]
    pub(crate) fn install() -> std::io::Result<Self> {
        use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
        let mut guard = Self::default();
        for signal in [SIGINT, SIGTERM, SIGHUP] {
            guard
                .hooks
                .push(signal_hook::flag::register(signal, guard.pending.clone())?);
        }
        Ok(guard)
    }

    #[cfg(not(unix))]
    pub(crate) fn install() -> std::io::Result<Self> {
        Ok(Self::default())
    }

    pub(crate) fn requested(&self) -> bool {
        #[cfg(unix)]
        return self.pending.load(std::sync::atomic::Ordering::Relaxed);
        #[cfg(not(unix))]
        false
    }
}

#[cfg(unix)]
impl Drop for Interrupt {
    fn drop(&mut self) {
        for hook in self.hooks.drain(..) {
            signal_hook::low_level::unregister(hook);
        }
    }
}
