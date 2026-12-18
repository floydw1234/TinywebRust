//! Site-tagged store-`Mutex` hold histogram (store-mutex audit, step S0).
//!
//! The audit's auth-hold tripwire (auth-hold p99 > 2 ms) cannot be evaluated
//! from outside the process (see the `store-mutex-measure*` reports), so the
//! binary records dataset-store guard hold durations in-process, tagged by
//! named site. This module is the ONE shared instrumentation owner: call
//! sites name their site and hold a [`SiteGuard`]; they own no histogram
//! state. Observation only — it never reads or writes dataset rows (those
//! stay owned by [`Store`](crate::store::Store)), never changes what any
//! guard contains, and preserves each site's lock semantics (poison
//! behavior matches the acquisition it replaces).
//!
//! Exposure is a periodic structured log line on the node's existing
//! `eprintln!` surface (the audit's S0 spec names no dedicated surface):
//! [`emit_periodic_log`] writes one `mutex_hold site=… …` line per site per
//! call, or a single `mutex_hold sites=0` line when no samples exist. The
//! 60 s cleanup thread (`crate::run` wiring in `lib.rs`) and the relay main
//! loop own the cadence; this module owns the counters and the format.
//!
//! Quantiles are nearest-rank over the retained window (see
//! [`MAX_SAMPLES_PER_SITE`]); count/min/max/mean are lifetime. Hold time is
//! measured from acquisition to release — queueing on the mutex is NOT
//! included, because the tripwire is about the hold.

use std::collections::HashMap;
use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::Instant;

use crate::store::Store;

/// Site tag for the member-auth critical sections: [`lock_store_site`]
/// acquisitions in `authenticate` and the `authenticate_enrolled`
/// follow-ups (`api.rs`). The three legs share one tag deliberately so the
/// auth-hold tripwire reads a single distribution (site=auth p99).
pub const SITE_AUTH: &str = "auth";

/// Retained hold samples per site (microseconds). Quantiles are computed
/// over this window; the lifetime count/sum/min/max are kept separately so
/// a long-lived node still reports exact totals. 4096 × 8 B = 32 KiB per
/// site worst case.
const MAX_SAMPLES_PER_SITE: usize = 4096;

/// Per-site counters. `samples` is a ring (overwrite-oldest when full);
/// `count`/`sum_micros`/`min_micros`/`max_micros` are lifetime.
struct SiteStats {
    count: u64,
    sum_micros: u64,
    min_micros: u64,
    max_micros: u64,
    samples: Vec<u64>,
    next: usize,
}

impl SiteStats {
    fn new() -> Self {
        SiteStats {
            count: 0,
            sum_micros: 0,
            min_micros: u64::MAX,
            max_micros: 0,
            samples: Vec::new(),
            next: 0,
        }
    }

    fn record(&mut self, micros: u64) {
        self.count += 1;
        self.sum_micros = self.sum_micros.saturating_add(micros);
        self.min_micros = self.min_micros.min(micros);
        self.max_micros = self.max_micros.max(micros);
        if self.samples.len() < MAX_SAMPLES_PER_SITE {
            self.samples.push(micros);
        } else {
            self.samples[self.next] = micros;
            self.next = (self.next + 1) % MAX_SAMPLES_PER_SITE;
        }
    }
}

/// The single registry behind every [`SiteGuard`].
struct Registry {
    sites: HashMap<&'static str, SiteStats>,
}

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

fn registry() -> &'static Mutex<Registry> {
    REGISTRY.get_or_init(|| {
        Mutex::new(Registry {
            sites: HashMap::new(),
        })
    })
}

fn record_sample(site: &'static str, micros: u64) {
    let mut reg = registry().lock().unwrap_or_else(|p| p.into_inner());
    reg.sites.entry(site).or_insert_with(SiteStats::new).record(micros);
}

/// A dataset-store guard that records its hold duration (acquisition to
/// release, in microseconds) against `site` on drop. Derefs to [`Store`]
/// so instrumented call sites keep their existing shape.
///
/// Drop order is load-bearing: the inner store guard is released FIRST and
/// the registry is locked only afterwards, so instrumentation never nests
/// inside a store hold and never contends with request paths while they
/// hold the dataset gate.
pub struct SiteGuard<'a> {
    inner: Option<MutexGuard<'a, Store>>,
    site: &'static str,
    start: Instant,
}

impl<'a> Deref for SiteGuard<'a> {
    type Target = Store;
    fn deref(&self) -> &Store {
        self.inner.as_ref().expect("SiteGuard used after release")
    }
}

impl DerefMut for SiteGuard<'_> {
    fn deref_mut(&mut self) -> &mut Store {
        self.inner.as_mut().expect("SiteGuard used after release")
    }
}

impl Drop for SiteGuard<'_> {
    fn drop(&mut self) {
        // Release the dataset gate before touching instrumentation.
        drop(self.inner.take());
        let micros = self.start.elapsed().as_micros().min(u64::MAX as u128) as u64;
        record_sample(self.site, micros);
    }
}

/// Acquire `store` and time the hold against `site`. Poison semantics match
/// the plain `.lock().unwrap()` acquisitions this replaces: a poisoned
/// mutex panics here exactly as it did at the call site before S0.
pub fn lock_store_site<'a>(store: &'a Mutex<Store>, site: &'static str) -> SiteGuard<'a> {
    let guard = store.lock().unwrap();
    // Hold time starts at acquisition: queueing on the mutex is the
    // contention signal, not the hold the tripwire measures.
    SiteGuard {
        inner: Some(guard),
        site,
        start: Instant::now(),
    }
}

/// Nearest-rank quantile over a pre-sorted slice (`q` in (0, 1]).
/// Returns 0 for an empty slice.
fn quantile_sorted(sorted: &[u64], q: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (q * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

/// Point-in-time view of one site's histogram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteSnapshot {
    /// The site tag this snapshot describes.
    pub site: &'static str,
    /// Lifetime sample count (never windowed).
    pub count: u64,
    /// Retained samples the quantiles are computed over.
    pub window: usize,
    /// Nearest-rank p50 over the retained window, microseconds.
    pub p50_us: u64,
    /// Nearest-rank p99 over the retained window, microseconds.
    pub p99_us: u64,
    /// Lifetime minimum hold, microseconds.
    pub min_us: u64,
    /// Lifetime maximum hold, microseconds.
    pub max_us: u64,
    /// Lifetime mean hold (sum / count), microseconds.
    pub mean_us: u64,
}

/// Snapshot every site with at least one sample, ordered by site tag.
/// Sites with no samples (including never-instrumented paths) are absent:
/// uninstrumented acquisitions record nothing and appear nowhere.
pub fn snapshot() -> Vec<SiteSnapshot> {
    let reg = registry().lock().unwrap_or_else(|p| p.into_inner());
    let mut out = Vec::with_capacity(reg.sites.len());
    for (site, stats) in reg.sites.iter() {
        if stats.count == 0 {
            continue;
        }
        let mut sorted = stats.samples.clone();
        sorted.sort_unstable();
        out.push(SiteSnapshot {
            site,
            count: stats.count,
            window: stats.samples.len(),
            p50_us: quantile_sorted(&sorted, 0.50),
            p99_us: quantile_sorted(&sorted, 0.99),
            min_us: if stats.min_micros == u64::MAX {
                0
            } else {
                stats.min_micros
            },
            max_us: stats.max_micros,
            mean_us: stats.sum_micros / stats.count.max(1),
        });
    }
    out.sort_by(|a, b| a.site.cmp(b.site));
    out
}

/// Render the periodic structured log lines: one `mutex_hold site=… …` line
/// per site with samples, or a single `mutex_hold sites=0` line when the
/// histogram is empty (never fake zeros dressed as data).
pub fn render_log_lines() -> Vec<String> {
    let snaps = snapshot();
    if snaps.is_empty() {
        return vec!["mutex_hold sites=0".to_string()];
    }
    snaps
        .iter()
        .map(|s| {
            format!(
                "mutex_hold site={} count={} win={} p50_us={} p99_us={} min_us={} max_us={} mean_us={}",
                s.site, s.count, s.window, s.p50_us, s.p99_us, s.min_us, s.max_us, s.mean_us
            )
        })
        .collect()
}

/// Write the periodic structured log lines to the node's log surface.
/// Called by the existing periodic loops (node cleanup thread, relay main
/// loop); this function owns the format, the callers own the cadence.
pub fn emit_periodic_log() {
    for line in render_log_lines() {
        eprintln!("{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Serialize the registry-touching tests: the registry is one shared
    /// global, and Rust runs tests in parallel within one binary.
    static TEST_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

    fn test_guard() -> std::sync::MutexGuard<'static, ()> {
        TEST_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    fn reset_registry() {
        let mut reg = registry().lock().unwrap_or_else(|p| p.into_inner());
        reg.sites.clear();
    }

    fn find_site(snaps: &[SiteSnapshot], site: &str) -> Option<SiteSnapshot> {
        snaps.iter().find(|s| s.site == site).cloned()
    }

    #[test]
    fn held_guard_records_site_tagged_sample() {
        let _t = test_guard();
        reset_registry();
        let store = Mutex::new(Store::open_in_memory().unwrap());
        {
            let _guard = lock_store_site(&store, "test-site");
            std::thread::sleep(Duration::from_millis(5));
        }
        let snaps = snapshot();
        let s = find_site(&snaps, "test-site").expect("instrumented hold must record a sample");
        assert_eq!(s.count, 1, "one hold records exactly one sample");
        assert_eq!(s.window, 1);
        // 5 ms sleep: generous bounds (scheduling can only stretch it).
        assert!(
            s.p50_us >= 4_000,
            "p50 {} us below the 5 ms floor",
            s.p50_us
        );
        assert!(
            s.p50_us < 5_000_000,
            "p50 {} us absurdly large",
            s.p50_us
        );
        assert_eq!(s.p99_us, s.p50_us, "single sample: p99 == p50");
        assert_eq!(s.min_us, s.p50_us);
        assert_eq!(s.max_us, s.p50_us);
        assert_eq!(s.mean_us, s.p50_us);
    }

    #[test]
    fn uninstrumented_paths_record_nothing_extra() {
        let _t = test_guard();
        reset_registry();
        let store = Mutex::new(Store::open_in_memory().unwrap());
        // Plain acquisition, the shape of the ~620 uninstrumented sites.
        {
            let _guard = store.lock().unwrap();
            std::thread::sleep(Duration::from_millis(2));
        }
        // The sync helper path (poison-tolerant, uninstrumented by S0).
        {
            let _guard = crate::sync::lock_store(&store);
            std::thread::sleep(Duration::from_millis(2));
        }
        let snaps = snapshot();
        assert!(
            snaps.is_empty(),
            "uninstrumented holds must record nothing, got {snaps:?}"
        );
        assert_eq!(render_log_lines(), vec!["mutex_hold sites=0".to_string()]);
    }

    #[test]
    fn instrumented_and_plain_holds_do_not_mix() {
        let _t = test_guard();
        reset_registry();
        let store = Mutex::new(Store::open_in_memory().unwrap());
        {
            let _guard = store.lock().unwrap();
        }
        {
            let _guard = lock_store_site(&store, SITE_AUTH);
        }
        {
            let _guard = store.lock().unwrap();
        }
        let snaps = snapshot();
        assert_eq!(snaps.len(), 1, "only the tagged site appears: {snaps:?}");
        assert_eq!(snaps[0].site, SITE_AUTH);
        assert_eq!(snaps[0].count, 1, "plain holds add no samples");
    }

    #[test]
    fn quantiles_are_nearest_rank() {
        // 1..=100: p50 = 50 (rank 50), p99 = 99 (rank 99).
        let sorted: Vec<u64> = (1..=100).collect();
        assert_eq!(quantile_sorted(&sorted, 0.50), 50);
        assert_eq!(quantile_sorted(&sorted, 0.99), 99);
        assert_eq!(quantile_sorted(&[], 0.99), 0);
        assert_eq!(quantile_sorted(&[7], 0.50), 7);
    }

    #[test]
    fn window_caps_but_lifetime_count_grows() {
        let _t = test_guard();
        reset_registry();
        for i in 0..(MAX_SAMPLES_PER_SITE + 500) {
            record_sample("cap-site", (i % 1000) as u64);
        }
        let snaps = snapshot();
        let s = find_site(&snaps, "cap-site").expect("cap-site must exist");
        assert_eq!(s.window, MAX_SAMPLES_PER_SITE);
        assert_eq!(s.count, (MAX_SAMPLES_PER_SITE + 500) as u64);
        assert_eq!(s.min_us, 0);
        assert_eq!(s.max_us, 999);
    }

    #[test]
    fn log_lines_carry_site_and_counts() {
        let _t = test_guard();
        reset_registry();
        record_sample(SITE_AUTH, 100);
        record_sample(SITE_AUTH, 300);
        let lines = render_log_lines();
        assert_eq!(lines.len(), 1);
        let line = &lines[0];
        assert!(line.starts_with("mutex_hold site=auth "), "line: {line}");
        assert!(line.contains("count=2"), "line: {line}");
        assert!(line.contains("win=2"), "line: {line}");
        assert!(line.contains("p50_us="), "line: {line}");
        assert!(line.contains("p99_us="), "line: {line}");
    }
}
