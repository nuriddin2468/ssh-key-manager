//! Work on many copies of the database at once, on a few threads: within a
//! bound on the memory their key derivations take together, and with one new
//! file at a time on the disk.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;

const MIB: u64 = 1024 * 1024;

/// Memory for all of them together, in bytes. One of the app's own copies
/// takes 32 MiB and its contents: a phone, which ends apps that take much, does
/// two at once.
const MEMORY: u64 = if cfg!(any(target_os = "android", target_os = "ios")) {
    80 * MIB
} else {
    256 * MIB
};

/// Runs `work` on each of `items`, in no order, and returns once all are done.
/// Each needs `least` bytes of memory: no more threads than have room for it.
pub(super) fn each<T: Sync>(items: &[T], least: u64, work: impl Fn(&T, &Shared) + Sync) {
    let shared = Shared {
        memory: Memory::new(MEMORY),
        writing: Mutex::new(()),
    };
    let next = AtomicUsize::new(0);
    let run = || {
        while let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) {
            work(item, &shared);
        }
    };
    let room = usize::try_from(MEMORY / least).unwrap_or(usize::MAX);
    thread::scope(|scope| {
        for _ in 1..threads().min(room).min(items.len()) {
            scope.spawn(run);
        }
        run();
    });
}

/// Each key derivation has two lanes, and so two threads of its own.
fn threads() -> usize {
    thread::available_parallelism().map_or(1, |cores| cores.get().div_ceil(2))
}

/// What the threads take turns with.
pub(super) struct Shared {
    pub(super) memory: Memory,
    writing: Mutex<()>,
}

impl Shared {
    /// Held while a new file takes its old one's place: until then both are
    /// on the disk, which may have room for one more and not for several.
    pub(super) fn writing(&self) -> MutexGuard<'_, ()> {
        self.writing.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Memory, in bytes.
pub(super) struct Memory {
    all: u64,
    free: Mutex<u64>,
    freed: Condvar,
}

impl Memory {
    fn new(all: u64) -> Self {
        Self {
            all,
            free: Mutex::new(all),
            freed: Condvar::new(),
        }
    }

    /// Waits until `bytes` are free and holds them until dropped. One that
    /// takes more than there is waits until it is alone.
    pub(super) fn hold(&self, bytes: u64) -> Held<'_> {
        let bytes = bytes.min(self.all);
        let mut free = self
            .freed
            .wait_while(self.free(), |free| *free < bytes)
            .unwrap_or_else(PoisonError::into_inner);
        *free -= bytes;
        Held {
            memory: self,
            bytes,
        }
    }

    fn free(&self) -> MutexGuard<'_, u64> {
        self.free.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(super) struct Held<'a> {
    memory: &'a Memory,
    bytes: u64,
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        *self.memory.free() += self.bytes;
        self.memory.freed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_item_is_done_once() {
        for count in [0, 1, 2, 100] {
            let items: Vec<AtomicUsize> = (0..count).map(|_| AtomicUsize::new(0)).collect();
            each(&items, 32 * MIB, |item, shared| {
                let _held = shared.memory.hold(32 * MIB);
                item.fetch_add(1, Ordering::Relaxed);
            });
            assert!(items.iter().all(|item| item.load(Ordering::Relaxed) == 1));
        }
    }

    /// A phone does two of the app's own copies at once, a computer more.
    #[test]
    fn a_phone_takes_less_memory() {
        let at_once = MEMORY / crate::vault::KDF_MEMORY;
        if cfg!(any(target_os = "android", target_os = "ios")) {
            assert_eq!(at_once, 2);
        } else {
            assert!(at_once > 2);
        }
    }

    /// Together they never hold more than there is, whatever each asks for, and
    /// one that asks for more than that is alone.
    #[test]
    fn the_memory_is_a_bound() {
        let memory = Memory::new(10);
        let used = Mutex::new((0, 0));
        thread::scope(|scope| {
            for wanted in [3, 4, 99, 5, 10, 1, 7, 2] {
                let (memory, used) = (&memory, &used);
                scope.spawn(move || {
                    for _ in 0..200 {
                        let held = memory.hold(wanted);
                        assert_eq!(held.bytes, wanted.min(10));
                        {
                            let mut used = used.lock().unwrap();
                            used.0 += held.bytes;
                            used.1 = used.1.max(used.0);
                        }
                        thread::yield_now();
                        used.lock().unwrap().0 -= held.bytes;
                    }
                });
            }
        });
        assert_eq!(*memory.free(), 10);
        let (left, most) = *used.lock().unwrap();
        assert_eq!((left, most), (0, 10));
    }
}
