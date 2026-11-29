//! `RAND_PROVE_PROFILE=1`: where one proof's wall time goes, by stage.
//!
//! The prover is Plonky3's batch STARK, which already marks its stages with `tracing` spans
//! (`prove_batch`, `randomize polys`, `coset_lde_batch_with_transform`, `build merkle tree`,
//! `compute quotient`, `FRI prover`, …). With the variable set, `rand perp prove` installs a
//! subscriber that records those spans — Plonky3's targets only, `debug` level, nothing printed
//! while proving — and prints a breakdown on stderr after the proof:
//!
//! - each span path (to depth 3) with its count, the sum of its spans' lifetimes and the wall
//!   time their union covers;
//! - the wall covered by each stage class (LDE/DFT, Merkle, quotient, `randomize polys`, FRI,
//!   opening), and the union of LDE/DFT and Merkle — the work `rand-zkvm-cuda` moves to a GPU —
//!   with the Amdahl bound it implies: `total / (total − that union)`, the speed-up if the
//!   device made those stages free and nothing else changed (an upper bound: a span that ran
//!   beside other work frees less than its wall);
//! - the matrices the Merkle commits hashed (`build merkle tree`'s own `dimensions` field), which
//!   size what a device has to hold.
//!
//! On the CUDA backend the LDEs and Merkle trees are `rand-zkvm-cuda`'s, which carry no spans:
//! there the device work shows up only as time inside `prove_batch` no other span covers.
//! Unset, nothing is installed and nothing changes.

use std::fmt::Write as _;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id};
use tracing::Subscriber;
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;

/// The variable that turns the breakdown on (any non-empty value but `0`).
pub const ENV: &str = "RAND_PROVE_PROFILE";

struct Rec {
    path: Vec<&'static str>,
    start: Instant,
    end: Instant,
    dims: Option<String>,
}

#[derive(Default)]
struct Collector {
    spans: Mutex<Vec<Rec>>,
}

struct Opened {
    start: Instant,
    dims: Option<String>,
}

#[derive(Default)]
struct Dims(Option<String>);

impl Visit for Dims {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if matches!(field.name(), "dims" | "dimensions" | "added_bits") {
            let v = format!("{value:?}");
            let v = v.trim_matches('"').to_string();
            self.0 = Some(match self.0.take() {
                Some(prev) => format!("{prev} {}={v}", field.name()),
                None => format!("{}={v}", field.name()),
            });
        }
    }
}

struct Recorder(Arc<Collector>);

impl<S: Subscriber + for<'a> LookupSpan<'a>> Layer<S> for Recorder {
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let mut d = Dims::default();
        attrs.record(&mut d);
        if let Some(span) = ctx.span(id) {
            span.extensions_mut().insert(Opened { start: Instant::now(), dims: d.0 });
        }
    }

    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(&id) else { return };
        let end = Instant::now();
        let path: Vec<&'static str> = span.scope().from_root().map(|s| s.name()).collect();
        let ext = span.extensions();
        let Some(o) = ext.get::<Opened>() else { return };
        self.0.spans.lock().unwrap().push(Rec { path, start: o.start, end, dims: o.dims.clone() });
    }
}

static COLLECTOR: OnceLock<Option<Arc<Collector>>> = OnceLock::new();

fn enabled(v: Option<&str>) -> bool {
    v.is_some_and(|v| !v.is_empty() && v != "0")
}

/// One proof being profiled: [`start`] before it, [`Profile::report`] after.
pub struct Profile {
    collector: Arc<Collector>,
    t0: Instant,
}

/// With [`ENV`] set, the profile of the proof about to start (the subscriber is installed on the
/// first call); `None` otherwise, or when another global subscriber is already installed.
pub fn start() -> Option<Profile> {
    let collector = COLLECTOR
        .get_or_init(|| {
            if !enabled(std::env::var(ENV).ok().as_deref()) {
                return None;
            }
            let c = Arc::new(Collector::default());
            let layer = Recorder(c.clone()).with_filter(tracing_subscriber::filter::filter_fn(|m| {
                m.is_span() && m.target().starts_with("p3_") && *m.level() <= tracing::Level::DEBUG
            }));
            let subscriber = tracing_subscriber::registry().with(layer);
            tracing::subscriber::set_global_default(subscriber).ok().map(|()| c)
        })
        .clone()?;
    collector.spans.lock().unwrap().clear();
    Some(Profile { collector, t0: Instant::now() })
}

/// The wall time the union of `iv` covers.
fn union(mut iv: Vec<(Instant, Instant)>) -> Duration {
    iv.sort_by_key(|i| i.0);
    let mut total = Duration::ZERO;
    let mut cur: Option<(Instant, Instant)> = None;
    for (s, e) in iv {
        match cur {
            Some((cs, ce)) if s <= ce => cur = Some((cs, ce.max(e))),
            Some((cs, ce)) => {
                total += ce - cs;
                cur = Some((s, e));
            }
            None => cur = Some((s, e)),
        }
    }
    if let Some((cs, ce)) = cur {
        total += ce - cs;
    }
    total
}

/// The stage class a span name belongs to, by Plonky3 0.7's span names.
fn class(name: &str) -> Option<&'static str> {
    Some(match name {
        "build merkle tree" | "first digest layer" => "merkle",
        n if n.contains("lde") || n.contains("dft") || n.starts_with("first_half") || n.starts_with("second_half") => "lde/dft",
        "compute quotient" | "compute quotient polynomial" | "Compute Selectors" => "quotient",
        "randomize polys" => "randomize polys",
        "FRI prover" | "commit phase" | "query phase" | "fold_matrix" => "fri",
        "evaluate matrix" | "reduce matrix quotient" | "compress mat" | "open" | "open_with_preprocessing" => "open",
        _ => return None,
    })
}

fn secs(d: Duration) -> f64 {
    d.as_secs_f64()
}

impl Profile {
    /// The breakdown of everything recorded since [`start`], as text for stderr.
    pub fn report(&self) -> String {
        let total = self.t0.elapsed();
        let recs = std::mem::take(&mut *self.collector.spans.lock().unwrap());
        let recs: Vec<Rec> = recs.into_iter().filter(|r| r.start >= self.t0).collect();
        let pct = |d: Duration| 100.0 * secs(d) / secs(total).max(1e-9);
        let mut out = String::new();
        let _ = writeln!(out, "--- {ENV}: {} spans over {:.1} s ---", recs.len(), secs(total));

        // Span paths to depth 3, in order of first start.
        struct PathRow {
            path: String,
            first: Instant,
            count: usize,
            sum: Duration,
            spans: Vec<(Instant, Instant)>,
        }
        let mut paths: Vec<PathRow> = Vec::new();
        for r in &recs {
            if r.path.len() > 3 {
                continue;
            }
            let p = r.path.join(" > ");
            match paths.iter_mut().find(|e| e.path == p) {
                Some(e) => {
                    e.first = e.first.min(r.start);
                    e.count += 1;
                    e.sum += r.end - r.start;
                    e.spans.push((r.start, r.end));
                }
                None => paths.push(PathRow { path: p, first: r.start, count: 1, sum: r.end - r.start, spans: vec![(r.start, r.end)] }),
            }
        }
        paths.sort_by_key(|e| e.first);
        let _ = writeln!(out, "{:>8} {:>10} {:>10} {:>6}  span path (depth <= 3)", "count", "sum s", "wall s", "wall%");
        for row in paths {
            let w = union(row.spans);
            if pct(w) < 0.2 {
                continue;
            }
            let _ = writeln!(out, "{:>8} {:>10.2} {:>10.2} {:>5.1}%  {}", row.count, secs(row.sum), secs(w), pct(w), row.path);
        }

        // Stage classes, by any span on the path (outermost class wins for nested spans of the same
        // class; a Merkle commit inside FRI counts as Merkle and as FRI).
        let mut by_class: std::collections::BTreeMap<&str, Vec<(Instant, Instant)>> = Default::default();
        for r in &recs {
            if let Some(c) = r.path.last().and_then(|n| class(n)) {
                by_class.entry(c).or_default().push((r.start, r.end));
            }
        }
        let _ = writeln!(out, "{:>10} {:>6}  stage class (wall covered)", "wall s", "%");
        for (c, iv) in &by_class {
            let w = union(iv.clone());
            let _ = writeln!(out, "{:>10.2} {:>5.1}%  {c}", secs(w), pct(w));
        }
        let device: Vec<(Instant, Instant)> =
            ["lde/dft", "merkle"].iter().flat_map(|c| by_class.get(c).cloned().unwrap_or_default()).collect();
        let dw = union(device);
        let rest = total.saturating_sub(dw);
        let _ = writeln!(
            out,
            "{:>10.2} {:>5.1}%  LDE/DFT ∪ Merkle — what rand-zkvm-cuda moves to the device; Amdahl bound {:.2}x (total / the rest, {:.1} s)",
            secs(dw),
            pct(dw),
            secs(total) / secs(rest).max(1e-9),
            secs(rest)
        );

        // What the Merkle commits hashed: each commit's leaf matrices (width x height).
        let mut commits: Vec<&Rec> = recs.iter().filter(|r| r.path.last() == Some(&"build merkle tree")).collect();
        commits.sort_by_key(|r| r.start);
        if !commits.is_empty() {
            let _ = writeln!(out, "merkle commits (leaf matrices, width x height incl. salt columns):");
            for r in commits.iter().filter(|r| r.end - r.start >= Duration::from_millis(50)) {
                let _ = writeln!(
                    out,
                    "  {:>8.2} s  under {}  {}",
                    secs(r.end - r.start),
                    r.path[..r.path.len() - 1].join(" > "),
                    r.dims.as_deref().unwrap_or("-")
                );
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_variable_turns_it_on_and_zero_or_empty_does_not() {
        assert!(enabled(Some("1")));
        assert!(enabled(Some("yes")));
        assert!(!enabled(Some("0")));
        assert!(!enabled(Some("")));
        assert!(!enabled(None));
    }

    #[test]
    fn a_union_counts_overlap_once() {
        let t = Instant::now();
        let s = |a: u64, b: u64| (t + Duration::from_millis(a), t + Duration::from_millis(b));
        assert_eq!(union(vec![s(0, 10), s(5, 15), s(20, 30)]), Duration::from_millis(25));
        assert_eq!(union(vec![]), Duration::ZERO);
    }

    #[test]
    fn plonky3s_stage_spans_have_a_class() {
        assert_eq!(class("build merkle tree"), Some("merkle"));
        assert_eq!(class("coset_lde_batch_with_transform"), Some("lde/dft"));
        assert_eq!(class("second_half_general"), Some("lde/dft"), "Radix2DitParallel's own stages");
        assert_eq!(class("compute quotient"), Some("quotient"));
        assert_eq!(class("randomize polys"), Some("randomize polys"));
        assert_eq!(class("FRI prover"), Some("fri"));
        assert_eq!(class("prove_batch"), None);
    }
}
