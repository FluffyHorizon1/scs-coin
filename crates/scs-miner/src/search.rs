//! Nonce search and benchmarking across threads.
//!
//! Each thread builds its own [`Hasher`] (see the note in [`crate::pow`]),
//! then walks every `threads`-th nonce from its start. The first solution
//! stops all threads.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::job::Job;
use crate::pow::{Hasher, HasherOptions, PowError};

/// How hashes are spread over threads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchParams {
    pub key: Vec<u8>,
    pub options: HasherOptions,
    pub threads: usize,
}

/// A nonce that meets the job's target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Solution {
    pub nonce: u32,
    pub hash: [u8; 32],
    /// The job's blob with the nonce written in.
    pub blob: Vec<u8>,
}

/// How a search ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Found(Solution),
    /// Every nonce from the job's start to `u32::MAX` was tried.
    Exhausted,
    /// The time limit passed first.
    TimedOut,
}

/// Counts from a finished search or benchmark.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Stats {
    pub hashes: u64,
    /// Time spent building hashers (cache or dataset), slowest thread.
    pub setup: Duration,
    /// Time spent hashing, after every thread was ready.
    pub hashing: Duration,
}

impl Stats {
    pub fn hashes_per_second(&self) -> f64 {
        let secs = self.hashing.as_secs_f64();
        if secs > 0.0 {
            self.hashes as f64 / secs
        } else {
            0.0
        }
    }
}

const FLUSH_EVERY: u64 = 16;

struct Shared {
    ready: AtomicUsize,
    failed: AtomicBool,
    go: AtomicBool,
    stop: AtomicBool,
    hashes: AtomicU64,
}

impl Shared {
    fn new() -> Self {
        Self {
            ready: AtomicUsize::new(0),
            failed: AtomicBool::new(false),
            go: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            hashes: AtomicU64::new(0),
        }
    }

    /// Stops every thread if `result` is an error, and passes it on.
    fn halt_on_error<T>(&self, result: Result<T, PowError>) -> Result<T, PowError> {
        if result.is_err() {
            self.stop.store(true, Ordering::Release);
        }
        result
    }

    /// Waits for the start signal. False if the run was called off.
    fn wait_for_go(&self) -> bool {
        while !self.go.load(Ordering::Acquire) {
            if self.stop.load(Ordering::Acquire) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        !self.stop.load(Ordering::Acquire)
    }
}

/// Builds the hasher, then reports ready, or reports failure.
fn build(shared: &Shared, params: &SearchParams) -> Result<Hasher, PowError> {
    match Hasher::new(&params.key, params.options) {
        Ok(h) => {
            shared.ready.fetch_add(1, Ordering::AcqRel);
            Ok(h)
        }
        Err(e) => {
            shared.failed.store(true, Ordering::Release);
            shared.stop.store(true, Ordering::Release);
            Err(e)
        }
    }
}

/// Starts the threads once all are ready. Returns the setup time, or `None`
/// if a thread failed to build its hasher.
fn release_when_ready(shared: &Shared, threads: usize, started: Instant) -> Option<Duration> {
    loop {
        if shared.failed.load(Ordering::Acquire) {
            return None;
        }
        if shared.ready.load(Ordering::Acquire) == threads {
            let setup = started.elapsed();
            shared.go.store(true, Ordering::Release);
            return Some(setup);
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn first_error(results: Vec<Result<(), PowError>>) -> Result<(), PowError> {
    results.into_iter().collect()
}

/// Searches `job` until a solution, the end of the nonce space, or
/// `time_limit`. `progress` is called about once per `progress_every` with
/// the hashes so far and the hashing time.
pub fn mine(
    job: &Job,
    params: &SearchParams,
    time_limit: Option<Duration>,
    progress_every: Duration,
    mut progress: impl FnMut(u64, Duration),
) -> Result<(Outcome, Stats), PowError> {
    let threads = params.threads.max(1);
    let shared = Shared::new();
    let (tx, rx) = mpsc::channel::<Solution>();
    let started = Instant::now();
    let mut setup = Duration::ZERO;
    let mut hashing_started = None;
    let mut found = None;
    let mut timed_out = false;

    let results = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(threads);
        for t in 0..threads {
            let tx = tx.clone();
            let shared = &shared;
            handles.push(scope.spawn(move || -> Result<(), PowError> {
                let hasher = build(shared, params)?;
                if !shared.wait_for_go() {
                    return Ok(());
                }
                let mut buf = job.blob().to_vec();
                let mut nonce = u64::from(job.start_nonce()) + t as u64;
                let mut local = 0u64;
                while nonce <= u64::from(u32::MAX) {
                    if local.is_multiple_of(FLUSH_EVERY) && shared.stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let n = nonce as u32;
                    job.write_nonce(&mut buf, n);
                    let hash = shared.halt_on_error(hasher.hash(&buf))?;
                    local += 1;
                    if local.is_multiple_of(FLUSH_EVERY) {
                        shared.hashes.fetch_add(FLUSH_EVERY, Ordering::Relaxed);
                    }
                    if job.meets(&hash) {
                        if !shared.stop.swap(true, Ordering::AcqRel) {
                            let _ = tx.send(Solution {
                                nonce: n,
                                hash,
                                blob: buf.clone(),
                            });
                        }
                        break;
                    }
                    nonce += threads as u64;
                }
                shared
                    .hashes
                    .fetch_add(local % FLUSH_EVERY, Ordering::Relaxed);
                Ok(())
            }));
        }
        drop(tx);

        match release_when_ready(&shared, threads, started) {
            Some(s) => {
                setup = s;
                hashing_started = Some(Instant::now());
                let mut last_report = Instant::now();
                loop {
                    match rx.recv_timeout(Duration::from_millis(50)) {
                        Ok(solution) => {
                            found = Some(solution);
                            break;
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                    }
                    let elapsed = hashing_started.map_or(Duration::ZERO, |t| t.elapsed());
                    if time_limit.is_some_and(|limit| elapsed >= limit) {
                        timed_out = true;
                        shared.stop.store(true, Ordering::Release);
                        break;
                    }
                    if last_report.elapsed() >= progress_every {
                        last_report = Instant::now();
                        progress(shared.hashes.load(Ordering::Relaxed), elapsed);
                    }
                }
            }
            None => shared.stop.store(true, Ordering::Release),
        }
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err(PowError::Other("a hashing thread panicked".into())))
            })
            .collect::<Vec<_>>()
    });
    first_error(results)?;

    let stats = Stats {
        hashes: shared.hashes.load(Ordering::Relaxed),
        setup,
        hashing: hashing_started.map_or(Duration::ZERO, |t| t.elapsed()),
    };
    let outcome = match (found, timed_out) {
        (Some(s), _) => Outcome::Found(s),
        (None, true) => Outcome::TimedOut,
        (None, false) => Outcome::Exhausted,
    };
    Ok((outcome, stats))
}

/// Hashes a fixed blob on every thread for `duration` after all hashers are
/// built, and reports the rate. No target is checked.
pub fn bench(params: &SearchParams, duration: Duration) -> Result<Stats, PowError> {
    let threads = params.threads.max(1);
    let shared = Shared::new();
    let started = Instant::now();
    let mut setup = Duration::ZERO;
    let mut hashing = Duration::ZERO;

    let results = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(threads);
        for t in 0..threads {
            let shared = &shared;
            handles.push(scope.spawn(move || -> Result<(), PowError> {
                let hasher = build(shared, params)?;
                if !shared.wait_for_go() {
                    return Ok(());
                }
                // A 76-byte blob, the size of a Monero hashing blob.
                let mut buf = [0u8; 76];
                buf[0] = t as u8;
                let mut counter = 0u32;
                let mut local = 0u64;
                while !shared.stop.load(Ordering::Relaxed) {
                    buf[39..43].copy_from_slice(&counter.to_le_bytes());
                    shared.halt_on_error(hasher.hash(&buf))?;
                    counter = counter.wrapping_add(1);
                    local += 1;
                }
                shared.hashes.fetch_add(local, Ordering::Relaxed);
                Ok(())
            }));
        }
        if let Some(s) = release_when_ready(&shared, threads, started) {
            setup = s;
            let t0 = Instant::now();
            std::thread::sleep(duration);
            shared.stop.store(true, Ordering::Release);
            hashing = t0.elapsed();
        } else {
            shared.stop.store(true, Ordering::Release);
        }
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err(PowError::Other("a hashing thread panicked".into())))
            })
            .collect::<Vec<_>>()
    });
    first_error(results)?;

    Ok(Stats {
        hashes: shared.hashes.load(Ordering::Relaxed),
        setup,
        hashing,
    })
}
