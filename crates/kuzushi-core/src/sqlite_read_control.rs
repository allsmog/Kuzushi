//! Interrupt ledger SQL through a progress handler that each store installs
//! once, when it opens its connection and still has exclusive access to it.
//! A controlled read only arms that handler for the duration of its query.
use crate::ScanCancellation;
use anyhow::{Context, Result};
use rusqlite::Connection;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Interruption state shared with one connection's progress handler.
#[derive(Clone, Default)]
pub(crate) struct ReadControl {
    armed: Arc<Mutex<Option<Interruption>>>,
}

#[derive(Clone)]
struct Interruption {
    cancellation: Option<ScanCancellation>,
    deadline: Option<Instant>,
}

impl ReadControl {
    /// Install the connection's progress handler. Owners call this once, while
    /// opening the connection; the handler stays inert until a read arms it.
    pub(crate) fn install(connection: &mut Connection) -> Result<Self> {
        let control = Self::default();
        let armed = Arc::clone(&control.armed);
        connection
            .progress_handler(1000, Some(move || armed_interruption(&armed)))
            .context("Could not install the SQLite read control")?;
        Ok(control)
    }

    fn replace(&self, next: Option<Interruption>) -> Option<Interruption> {
        let mut armed = self.armed.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::replace(&mut *armed, next)
    }
}

fn armed_interruption(armed: &Mutex<Option<Interruption>>) -> bool {
    let armed = armed.lock().unwrap_or_else(PoisonError::into_inner);
    armed
        .as_ref()
        .is_some_and(|state| interrupted(state.cancellation.as_ref(), state.deadline))
}

pub(crate) fn check(cancellation: Option<&ScanCancellation>) -> Result<()> {
    anyhow::ensure!(
        !cancellation.is_some_and(ScanCancellation::is_cancelled),
        "Read cancelled"
    );
    Ok(())
}

pub(crate) fn read<T>(
    control: &ReadControl,
    cancellation: Option<&ScanCancellation>,
    query: impl FnOnce() -> Result<T>,
) -> Result<T> {
    controlled_read(control, cancellation, None, query)
}

pub(crate) fn read_with_timeout<T>(
    control: &ReadControl,
    cancellation: Option<&ScanCancellation>,
    timeout: Duration,
    query: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .context("Invalid read timeout")?;
    controlled_read(control, cancellation, Some(deadline), query)
}

fn controlled_read<T>(
    control: &ReadControl,
    cancellation: Option<&ScanCancellation>,
    deadline: Option<Instant>,
    query: impl FnOnce() -> Result<T>,
) -> Result<T> {
    check(cancellation)?;
    check_deadline(deadline)?;
    let guard = ArmedRead::arm(control, cancellation, deadline);
    let result = query();
    drop(guard);
    check(cancellation)?;
    check_deadline(deadline)?;
    result
}

fn check_deadline(deadline: Option<Instant>) -> Result<()> {
    anyhow::ensure!(
        !deadline.is_some_and(|end| Instant::now() >= end),
        "Read exceeded its cooperative time allowance"
    );
    Ok(())
}

fn interrupted(cancellation: Option<&ScanCancellation>, deadline: Option<Instant>) -> bool {
    cancellation.is_some_and(ScanCancellation::is_cancelled)
        || deadline.is_some_and(|end| Instant::now() >= end)
}

/// Arms the handler for one read and restores the previous state on drop,
/// including when the query returns early or panics.
struct ArmedRead<'a> {
    control: &'a ReadControl,
    previous: Option<Interruption>,
}

impl<'a> ArmedRead<'a> {
    fn arm(
        control: &'a ReadControl,
        cancellation: Option<&ScanCancellation>,
        deadline: Option<Instant>,
    ) -> Self {
        let next = (cancellation.is_some() || deadline.is_some()).then(|| Interruption {
            cancellation: cancellation.cloned(),
            deadline,
        });
        let previous = control.replace(next);
        Self { control, previous }
    }
}

impl Drop for ArmedRead<'_> {
    fn drop(&mut self) {
        self.control.replace(self.previous.take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn controlled_connection() -> (Connection, ReadControl) {
        let mut connection = Connection::open_in_memory().unwrap();
        let control = ReadControl::install(&mut connection).unwrap();
        (connection, control)
    }

    const QUERY: &str = "WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM n WHERE x<5000) SELECT max(x) FROM n";

    #[test]
    fn an_expired_read_does_not_execute_or_poison_the_connection() {
        let (connection, control) = controlled_connection();
        let result: Result<()> = read_with_timeout(&control, None, Duration::ZERO, || {
            panic!("expired read must not run")
        });
        assert!(result.unwrap_err().to_string().contains("time allowance"));
        assert_eq!(
            connection
                .query_row("select 1", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1
        );
    }

    #[test]
    fn a_deadline_interrupts_sql_and_removes_its_callback() {
        let (connection, control) = controlled_connection();
        let result = read_with_timeout(&control, None, Duration::from_millis(5), || {
            Ok(connection.query_row("WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM n WHERE x<100000000) SELECT max(x) FROM n",
                [], |row| row.get::<_, i64>(0))?)
        });
        assert!(result.unwrap_err().to_string().contains("time allowance"));
        assert_eq!(
            connection
                .query_row(QUERY, [], |row| row.get::<_, i64>(0))
                .unwrap(),
            5000
        );
    }

    #[test]
    fn cancellation_during_sql_interrupts_work_and_clears_the_handler() {
        let (connection, control) = controlled_connection();
        let cancellation = ScanCancellation::default();
        let result: Result<i64> = read(&control, Some(&cancellation), || {
            cancellation.cancel();
            let error = connection
                .query_row(QUERY, [], |row| row.get::<_, i64>(0))
                .unwrap_err();
            assert_eq!(
                error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::OperationInterrupted)
            );
            Err(error.into())
        });
        assert!(result.unwrap_err().to_string().contains("cancelled"));
        assert_eq!(
            connection
                .query_row(QUERY, [], |row| row.get::<_, i64>(0))
                .unwrap(),
            5000
        );
    }

    #[test]
    fn failed_read_preserves_its_error_and_does_not_leave_a_callback() {
        let (connection, control) = controlled_connection();
        let cancellation = ScanCancellation::default();
        let result: Result<()> = read(&control, Some(&cancellation), || {
            anyhow::bail!("owned read failure")
        });
        assert_eq!(result.unwrap_err().to_string(), "owned read failure");
        cancellation.cancel();
        assert_eq!(
            connection
                .query_row(QUERY, [], |row| row.get::<_, i64>(0))
                .unwrap(),
            5000
        );
    }

    #[test]
    fn a_panicking_read_disarms_the_handler() {
        let (connection, control) = controlled_connection();
        let cancellation = ScanCancellation::default();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _: Result<()> = read(&control, Some(&cancellation), || panic!("owned panic"));
        }));
        assert!(panicked.is_err());
        cancellation.cancel();
        assert_eq!(
            connection
                .query_row(QUERY, [], |row| row.get::<_, i64>(0))
                .unwrap(),
            5000
        );
    }
}
