// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::BTreeMap;
use std::num::NonZero;
use std::panic::{self, AssertUnwindSafe};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread;

/// The number of worker threads for writing a payload: one per CPU. When this process cannot
/// read the number of CPUs, it logs this once and builds the operation data on the calling thread.
pub(crate) fn available_workers() -> usize {
    static WORKERS: OnceLock<usize> = OnceLock::new();
    *WORKERS.get_or_init(|| {
        thread::available_parallelism().map_or_else(
            |error| {
                eprintln!(
                    "The number of CPUs is unknown ({error}). This tool writes the payload on \
                     one thread."
                );
                0
            },
            NonZero::get,
        )
    })
}

pub(crate) fn map_in_order_on_workers<T: Send, R: Send, E>(
    workers: usize,
    mut items: impl Iterator<Item = Result<T, E>>,
    work: impl Fn(T) -> R + Sync,
    mut sink: impl FnMut(R) -> Result<(), E>,
) -> Result<(), E> {
    thread::scope(|scope| {
        let (jobs, job_queue) = mpsc::sync_channel(0);
        let job_queue = Arc::new(Mutex::new(job_queue));
        let (results, finished) = mpsc::channel();
        let started = (0..workers)
            .take_while(|_| {
                let (job_queue, work, results) = (Arc::clone(&job_queue), &work, results.clone());
                thread::Builder::new()
                    .spawn_scoped(scope, move || run_jobs(&job_queue, work, &results))
                    .is_ok()
            })
            .count();
        drop(results);
        if started == 0 {
            return items.try_for_each(|item| sink(work(item?)));
        }
        hand_on_in_order(2 * started, items, &jobs, &finished, sink)
    })
}

fn run_jobs<T, R>(
    job_queue: &Mutex<Receiver<(usize, T)>>,
    work: &impl Fn(T) -> R,
    results: &Sender<(usize, thread::Result<R>)>,
) {
    while let Some((place, item)) = take_job(job_queue) {
        let result = panic::catch_unwind(AssertUnwindSafe(|| work(item)));
        if results.send((place, result)).is_err() {
            return;
        }
    }
}

fn take_job<T>(job_queue: &Mutex<Receiver<(usize, T)>>) -> Option<(usize, T)> {
    let queue = job_queue.lock().unwrap_or_else(PoisonError::into_inner);
    queue.recv().ok()
}

fn hand_on_in_order<T, R, E>(
    window: usize,
    mut items: impl Iterator<Item = Result<T, E>>,
    jobs: &SyncSender<(usize, T)>,
    finished: &Receiver<(usize, thread::Result<R>)>,
    mut sink: impl FnMut(R) -> Result<(), E>,
) -> Result<(), E> {
    let mut waiting = BTreeMap::new();
    let (mut read, mut handed_on) = (0, 0);
    loop {
        while read < handed_on + window
            && let Some(item) = items.next()
        {
            jobs.send((read, item?))
                .expect("the workers take jobs until the scope ends");
            read += 1;
        }
        if read == handed_on {
            return Ok(());
        }
        let (place, result) = finished
            .recv()
            .expect("a worker sends the result of every job it takes");
        let _sent_once = waiting.insert(place, result);
        while let Some(result) = waiting.remove(&handed_on) {
            sink(result.unwrap_or_else(|panic| panic::resume_unwind(panic)))?;
            handed_on += 1;
        }
    }
}
