//! One system dialog at a time.
//!
//! The extension's unlock request, the unlock window, the quick window and
//! the main window can all ask for device unlock at once. While the helper
//! runs for a challenge, another request for the same challenge waits and
//! takes its result (the vault opens once, or the dismissal counts for
//! both); a request for another challenge waits for it to end, then runs.
//! Never two `pkexec` dialogs at once.

use std::sync::{Arc, Condvar, Mutex, PoisonError};

use crate::{Error, Result};

pub(super) struct Flights<T> {
    current: Mutex<Option<Arc<Flight<T>>>>,
}

struct Flight<T> {
    key: Vec<u8>,
    result: Mutex<Option<Result<T>>>,
    done: Condvar,
}

impl<T: Clone> Flights<T> {
    pub(super) const fn new() -> Self {
        Self {
            current: Mutex::new(None),
        }
    }

    /// Runs `work` for `key`, or takes the result of the run for `key` that
    /// is under way.
    pub(super) fn run(&self, key: &[u8], work: impl FnOnce() -> Result<T>) -> Result<T> {
        loop {
            let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(flight) = current.as_ref().map(Arc::clone) {
                drop(current);
                let result = flight.wait();
                if flight.key == key {
                    return result;
                }
                continue;
            }
            let flight = Arc::new(Flight {
                key: key.to_vec(),
                result: Mutex::new(None),
                done: Condvar::new(),
            });
            *current = Some(Arc::clone(&flight));
            drop(current);
            let landing = Landing {
                flights: self,
                flight: &flight,
            };
            let result = work();
            landing.land(result.clone());
            return result;
        }
    }
}

impl<T: Clone> Flight<T> {
    fn wait(&self) -> Result<T> {
        let mut result = self.result.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(result) = result.as_ref() {
                return result.clone();
            }
            result = self
                .done
                .wait(result)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// Ends the flight: stores its result, wakes the waiters and clears the
/// slot, also if `work` panicked.
struct Landing<'a, T: Clone> {
    flights: &'a Flights<T>,
    flight: &'a Flight<T>,
}

impl<T: Clone> Landing<'_, T> {
    fn land(self, result: Result<T>) {
        self.finish(result);
        std::mem::forget(self);
    }

    fn finish(&self, result: Result<T>) {
        *self
            .flight
            .result
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(result);
        *self
            .flights
            .current
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.flight.done.notify_all();
    }
}

impl<T: Clone> Drop for Landing<'_, T> {
    fn drop(&mut self) {
        self.finish(Err(Error::Unavailable(
            "the system dialog ended without a result".into(),
        )));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_second_request_for_the_same_key_takes_the_first_result() {
        static FLIGHTS: Flights<u32> = Flights::new();
        let runs = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(Barrier::new(2));
        let first = {
            let (runs, started) = (Arc::clone(&runs), Arc::clone(&started));
            thread::spawn(move || {
                FLIGHTS.run(b"vault", || {
                    runs.fetch_add(1, Ordering::SeqCst);
                    started.wait();
                    // Give the second request time to start waiting.
                    thread::sleep(Duration::from_millis(200));
                    Ok(7)
                })
            })
        };
        started.wait();
        let second = FLIGHTS.run(b"vault", || {
            runs.fetch_add(1, Ordering::SeqCst);
            Ok(8)
        });
        assert_eq!(first.join().unwrap(), Ok(7));
        assert_eq!(second, Ok(7));
        assert_eq!(runs.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_dismissal_counts_for_both() {
        static FLIGHTS: Flights<u32> = Flights::new();
        let started = Arc::new(Barrier::new(2));
        let first = {
            let started = Arc::clone(&started);
            thread::spawn(move || {
                FLIGHTS.run(b"vault", || {
                    started.wait();
                    thread::sleep(Duration::from_millis(200));
                    Err(Error::Cancelled)
                })
            })
        };
        started.wait();
        assert_eq!(FLIGHTS.run(b"vault", || Ok(1)), Err(Error::Cancelled));
        assert_eq!(first.join().unwrap(), Err(Error::Cancelled));
    }

    #[test]
    fn another_key_waits_then_runs_never_at_the_same_time() {
        static FLIGHTS: Flights<u32> = Flights::new();
        let inside = Arc::new(AtomicBool::new(false));
        let started = Arc::new(Barrier::new(2));
        let work = |inside: Arc<AtomicBool>, value: u32| {
            move || {
                assert!(!inside.swap(true, Ordering::SeqCst), "two runs at once");
                thread::sleep(Duration::from_millis(100));
                inside.store(false, Ordering::SeqCst);
                Ok(value)
            }
        };
        let first = {
            let (inside, started) = (Arc::clone(&inside), Arc::clone(&started));
            thread::spawn(move || {
                FLIGHTS.run(b"a", move || {
                    started.wait();
                    work(inside, 1)()
                })
            })
        };
        started.wait();
        assert_eq!(FLIGHTS.run(b"b", work(Arc::clone(&inside), 2)), Ok(2));
        assert_eq!(first.join().unwrap(), Ok(1));
    }

    #[test]
    fn a_panic_ends_the_flight() {
        static FLIGHTS: Flights<u32> = Flights::new();
        let panicked = thread::spawn(|| FLIGHTS.run(b"k", || panic!("boom"))).join();
        assert!(panicked.is_err());
        assert_eq!(FLIGHTS.run(b"k", || Ok(3)), Ok(3));
    }
}
