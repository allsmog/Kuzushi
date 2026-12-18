//! Test-only crash points at the annotation durability boundaries.
//!
//! Returning an error at a fault point drops the writer session and releases
//! the lock without running any later step. Every earlier durable step has
//! already been fsynced by its owner (content store, event log, projection
//! transaction), so the on-disk state matches a process that died there.
//! Release builds compile these checks to no-ops.
use anyhow::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AnnotationFaultPoint {
    BeforeObjectInstall,
    AfterObjectInstall,
    AfterProjectionBeforeAck,
}

#[cfg(not(test))]
pub(super) fn fail_if_injected(_point: AnnotationFaultPoint) -> Result<()> {
    Ok(())
}

#[cfg(test)]
pub(super) use injected::{fail_if_injected, inject_fault};

#[cfg(test)]
mod injected {
    use super::AnnotationFaultPoint;
    use anyhow::Result;
    use std::cell::Cell;

    thread_local! {
        static FAULT: Cell<Option<AnnotationFaultPoint>> = const { Cell::new(None) };
    }

    /// Clears any unfired fault when dropped.
    pub(in crate::storage_v3::review_annotation) struct FaultGuard;

    impl Drop for FaultGuard {
        fn drop(&mut self) {
            FAULT.with(|fault| fault.set(None));
        }
    }

    pub(in crate::storage_v3::review_annotation) fn inject_fault(
        point: AnnotationFaultPoint,
    ) -> FaultGuard {
        FAULT.with(|fault| fault.set(Some(point)));
        FaultGuard
    }

    pub(in crate::storage_v3::review_annotation) fn fail_if_injected(
        point: AnnotationFaultPoint,
    ) -> Result<()> {
        let fired = FAULT.with(|fault| fault.get() == Some(point));
        if fired {
            FAULT.with(|fault| fault.set(None));
            anyhow::bail!("injected annotation crash at {point:?}");
        }
        Ok(())
    }
}
