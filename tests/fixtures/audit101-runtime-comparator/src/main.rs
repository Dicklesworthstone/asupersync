//! Separate benchmark executable comparing production-default `asupersync`
//! against live pinned `tokio` in the same process without dev-dependency
//! feature unification (`#101`).

use std::alloc::{GlobalAlloc, Layout, System};
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use asupersync::Cx;
use asupersync::runtime::{Runtime, RuntimeBuilder};

struct CountingAlloc;

static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
static DEALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static REALLOC_COUNT: AtomicU64 = AtomicU64::new(0);

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        DEALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        REALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[derive(Clone, Copy, Debug)]
struct AllocSnapshot {
    allocs: u64,
    bytes: u64,
    deallocs: u64,
    reallocs: u64,
}

impl AllocSnapshot {
    fn now() -> Self {
        Self {
            allocs: ALLOC_COUNT.load(Ordering::Relaxed),
            bytes: ALLOC_BYTES.load(Ordering::Relaxed),
            deallocs: DEALLOC_COUNT.load(Ordering::Relaxed),
            reallocs: REALLOC_COUNT.load(Ordering::Relaxed),
        }
    }

    fn delta(self, start: Self) -> Self {
        Self {
            allocs: self.allocs.saturating_sub(start.allocs),
            bytes: self.bytes.saturating_sub(start.bytes),
            deallocs: self.deallocs.saturating_sub(start.deallocs),
            reallocs: self.reallocs.saturating_sub(start.reallocs),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Sample {
    total_ns: u64,
    spawn_ns: u64,
    join_ns: u64,
    allocs: u64,
    bytes: u64,
    ops: u64,
}

/// Future that yields `remaining` times before completing.
struct YieldNTimes {
    remaining: usize,
}

impl Future for YieldNTimes {
    type Output = usize;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.remaining == 0 {
            Poll::Ready(1)
        } else {
            self.remaining -= 1;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

fn asup_current() -> Runtime {
    RuntimeBuilder::current_thread()
        .build()
        .expect("build asupersync current_thread")
}

fn asup_multi(workers: usize) -> Runtime {
    RuntimeBuilder::new()
        .worker_threads(workers)
        .build()
        .expect("build asupersync multi_thread")
}

fn tokio_current() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("build tokio current_thread")
}

fn tokio_multi(workers: usize) -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .build()
        .expect("build tokio multi_thread")
}

// =========================================================================
// 1. Empty tasks: spawn N + join N
// =========================================================================

fn bench_asup_handle_empty(rt: &Runtime, n: usize) -> Sample {
    rt.block_on(async move {
        let handle = Runtime::current_handle().expect("current_handle");
        let mut joins = Vec::with_capacity(n);
        let a0 = AllocSnapshot::now();
        let t0 = Instant::now();
        for i in 0..n {
            joins.push(handle.spawn(async move { i }));
        }
        let t1 = Instant::now();
        let mut sum = 0usize;
        for j in joins {
            sum = sum.wrapping_add(j.await);
        }
        let t2 = Instant::now();
        let da = AllocSnapshot::now().delta(a0);
        black_box(sum);
        Sample {
            total_ns: t2.duration_since(t0).as_nanos() as u64,
            spawn_ns: t1.duration_since(t0).as_nanos() as u64,
            join_ns: t2.duration_since(t1).as_nanos() as u64,
            allocs: da.allocs,
            bytes: da.bytes,
            ops: n as u64,
        }
    })
}

fn bench_asup_cx_empty(rt: &Runtime, n: usize) -> Sample {
    rt.block_on(rt.handle().spawn(async move {
        let cx = Cx::current().expect("Cx::current");
        let mut handles = Vec::with_capacity(n);
        let a0 = AllocSnapshot::now();
        let t0 = Instant::now();
        for i in 0..n {
            handles.push(cx.spawn(move |_cx| async move { i }).expect("Cx::spawn"));
        }
        let t1 = Instant::now();
        let mut sum = 0usize;
        for mut h in handles {
            sum = sum.wrapping_add(h.join(&cx).await.expect("join"));
        }
        let t2 = Instant::now();
        let da = AllocSnapshot::now().delta(a0);
        black_box(sum);
        Sample {
            total_ns: t2.duration_since(t0).as_nanos() as u64,
            spawn_ns: t1.duration_since(t0).as_nanos() as u64,
            join_ns: t2.duration_since(t1).as_nanos() as u64,
            allocs: da.allocs,
            bytes: da.bytes,
            ops: n as u64,
        }
    }))
}

fn bench_tokio_empty(rt: &tokio::runtime::Runtime, n: usize) -> Sample {
    rt.block_on(async move {
        let mut joins = Vec::with_capacity(n);
        let a0 = AllocSnapshot::now();
        let t0 = Instant::now();
        for i in 0..n {
            joins.push(tokio::spawn(async move { i }));
        }
        let t1 = Instant::now();
        let mut sum = 0usize;
        for j in joins {
            sum = sum.wrapping_add(j.await.expect("tokio join"));
        }
        let t2 = Instant::now();
        let da = AllocSnapshot::now().delta(a0);
        black_box(sum);
        Sample {
            total_ns: t2.duration_since(t0).as_nanos() as u64,
            spawn_ns: t1.duration_since(t0).as_nanos() as u64,
            join_ns: t2.duration_since(t1).as_nanos() as u64,
            allocs: da.allocs,
            bytes: da.bytes,
            ops: n as u64,
        }
    })
}

// =========================================================================
// 2. Yielding tasks: spawn N tasks each yielding K times + join N
// =========================================================================

fn bench_asup_handle_yielding(rt: &Runtime, n: usize, yields: usize) -> Sample {
    rt.block_on(async move {
        let handle = Runtime::current_handle().expect("current_handle");
        let mut joins = Vec::with_capacity(n);
        let a0 = AllocSnapshot::now();
        let t0 = Instant::now();
        for _ in 0..n {
            joins.push(handle.spawn(YieldNTimes { remaining: yields }));
        }
        let t1 = Instant::now();
        let mut sum = 0usize;
        for j in joins {
            sum = sum.wrapping_add(j.await);
        }
        let t2 = Instant::now();
        let da = AllocSnapshot::now().delta(a0);
        black_box(sum);
        Sample {
            total_ns: t2.duration_since(t0).as_nanos() as u64,
            spawn_ns: t1.duration_since(t0).as_nanos() as u64,
            join_ns: t2.duration_since(t1).as_nanos() as u64,
            allocs: da.allocs,
            bytes: da.bytes,
            ops: n as u64,
        }
    })
}

fn bench_asup_cx_yielding(rt: &Runtime, n: usize, yields: usize) -> Sample {
    rt.block_on(rt.handle().spawn(async move {
        let cx = Cx::current().expect("Cx::current");
        let mut handles = Vec::with_capacity(n);
        let a0 = AllocSnapshot::now();
        let t0 = Instant::now();
        for _ in 0..n {
            handles.push(
                cx.spawn(move |_cx| YieldNTimes { remaining: yields })
                    .expect("Cx::spawn"),
            );
        }
        let t1 = Instant::now();
        let mut sum = 0usize;
        for mut h in handles {
            sum = sum.wrapping_add(h.join(&cx).await.expect("join"));
        }
        let t2 = Instant::now();
        let da = AllocSnapshot::now().delta(a0);
        black_box(sum);
        Sample {
            total_ns: t2.duration_since(t0).as_nanos() as u64,
            spawn_ns: t1.duration_since(t0).as_nanos() as u64,
            join_ns: t2.duration_since(t1).as_nanos() as u64,
            allocs: da.allocs,
            bytes: da.bytes,
            ops: n as u64,
        }
    }))
}

fn bench_tokio_yielding(rt: &tokio::runtime::Runtime, n: usize, yields: usize) -> Sample {
    rt.block_on(async move {
        let mut joins = Vec::with_capacity(n);
        let a0 = AllocSnapshot::now();
        let t0 = Instant::now();
        for _ in 0..n {
            joins.push(tokio::spawn(YieldNTimes { remaining: yields }));
        }
        let t1 = Instant::now();
        let mut sum = 0usize;
        for j in joins {
            sum = sum.wrapping_add(j.await.expect("tokio join"));
        }
        let t2 = Instant::now();
        let da = AllocSnapshot::now().delta(a0);
        black_box(sum);
        Sample {
            total_ns: t2.duration_since(t0).as_nanos() as u64,
            spawn_ns: t1.duration_since(t0).as_nanos() as u64,
            join_ns: t2.duration_since(t1).as_nanos() as u64,
            allocs: da.allocs,
            bytes: da.bytes,
            ops: n as u64,
        }
    })
}

// =========================================================================
// 3. Channel-bound tasks: bounded MPSC ping-pong + join
// =========================================================================

fn bench_asup_channel_bound(rt: &Runtime, msgs: usize) -> Sample {
    rt.block_on(rt.handle().spawn(async move {
        let cx = Cx::current().expect("Cx::current");
        let a0 = AllocSnapshot::now();
        let t0 = Instant::now();
        let (ping_tx, mut ping_rx) = asupersync::channel::mpsc::channel::<u64>(1);
        let (pong_tx, mut pong_rx) = asupersync::channel::mpsc::channel::<u64>(1);
        let mut echo = cx
            .spawn(move |cx| async move {
                while let Ok(v) = ping_rx.recv(&cx).await {
                    if pong_tx.send(&cx, v + 1).await.is_err() {
                        break;
                    }
                }
            })
            .expect("spawn echo");
        let t1 = Instant::now();
        let mut acc = 0u64;
        for i in 0..msgs as u64 {
            ping_tx.send(&cx, i).await.expect("ping");
            acc = acc.wrapping_add(pong_rx.recv(&cx).await.expect("pong"));
        }
        drop(ping_tx);
        echo.join(&cx).await.expect("join echo");
        let t2 = Instant::now();
        let da = AllocSnapshot::now().delta(a0);
        black_box(acc);
        Sample {
            total_ns: t2.duration_since(t0).as_nanos() as u64,
            spawn_ns: t1.duration_since(t0).as_nanos() as u64,
            join_ns: t2.duration_since(t1).as_nanos() as u64,
            allocs: da.allocs,
            bytes: da.bytes,
            ops: msgs as u64,
        }
    }))
}

fn bench_tokio_channel_bound(rt: &tokio::runtime::Runtime, msgs: usize) -> Sample {
    rt.block_on(async move {
        tokio::spawn(async move {
            let a0 = AllocSnapshot::now();
            let t0 = Instant::now();
            let (ping_tx, mut ping_rx) = tokio::sync::mpsc::channel::<u64>(1);
            let (pong_tx, mut pong_rx) = tokio::sync::mpsc::channel::<u64>(1);
            let echo = tokio::spawn(async move {
                while let Some(v) = ping_rx.recv().await {
                    if pong_tx.send(v + 1).await.is_err() {
                        break;
                    }
                }
            });
            let t1 = Instant::now();
            let mut acc = 0u64;
            for i in 0..msgs as u64 {
                ping_tx.send(i).await.expect("ping");
                acc = acc.wrapping_add(pong_rx.recv().await.expect("pong"));
            }
            drop(ping_tx);
            echo.await.expect("join echo");
            let t2 = Instant::now();
            let da = AllocSnapshot::now().delta(a0);
            black_box(acc);
            Sample {
                total_ns: t2.duration_since(t0).as_nanos() as u64,
                spawn_ns: t1.duration_since(t0).as_nanos() as u64,
                join_ns: t2.duration_since(t1).as_nanos() as u64,
                allocs: da.allocs,
                bytes: da.bytes,
                ops: msgs as u64,
            }
        })
        .await
        .expect("outer tokio task")
    })
}

// =========================================================================
// 4. Cancelled tasks: spawn N cooperatively cancellable tasks, cancel + join
// =========================================================================

fn bench_asup_cx_cancelled(rt: &Runtime, n: usize) -> Sample {
    rt.block_on(rt.handle().spawn(async move {
        let cx = Cx::current().expect("Cx::current");
        let mut handles = Vec::with_capacity(n);
        let a0 = AllocSnapshot::now();
        let t0 = Instant::now();
        for _ in 0..n {
            handles.push(
                cx.spawn(move |child_cx| async move {
                    loop {
                        if child_cx.checkpoint().is_err() {
                            return 0usize;
                        }
                        asupersync::runtime::yield_now().await;
                    }
                })
                .expect("Cx::spawn"),
            );
        }
        let t1 = Instant::now();
        for h in &handles {
            h.abort();
        }
        let mut cancelled_or_done = 0usize;
        for mut h in handles {
            let _ = h.join(&cx).await;
            cancelled_or_done += 1;
        }
        let t2 = Instant::now();
        let da = AllocSnapshot::now().delta(a0);
        black_box(cancelled_or_done);
        Sample {
            total_ns: t2.duration_since(t0).as_nanos() as u64,
            spawn_ns: t1.duration_since(t0).as_nanos() as u64,
            join_ns: t2.duration_since(t1).as_nanos() as u64,
            allocs: da.allocs,
            bytes: da.bytes,
            ops: n as u64,
        }
    }))
}

fn bench_tokio_cancelled(rt: &tokio::runtime::Runtime, n: usize) -> Sample {
    rt.block_on(async move {
        let mut handles = Vec::with_capacity(n);
        let a0 = AllocSnapshot::now();
        let t0 = Instant::now();
        for _ in 0..n {
            handles.push(tokio::spawn(async move {
                loop {
                    tokio::task::yield_now().await;
                }
            }));
        }
        let t1 = Instant::now();
        for h in &handles {
            h.abort();
        }
        let mut done = 0usize;
        for h in handles {
            let _ = h.await;
            done += 1;
        }
        let t2 = Instant::now();
        let da = AllocSnapshot::now().delta(a0);
        black_box(done);
        Sample {
            total_ns: t2.duration_since(t0).as_nanos() as u64,
            spawn_ns: t1.duration_since(t0).as_nanos() as u64,
            join_ns: t2.duration_since(t1).as_nanos() as u64,
            allocs: da.allocs,
            bytes: da.bytes,
            ops: n as u64,
        }
    })
}

// =========================================================================
// 5. Sequential 1-at-a-time spawn+join tail latency (p50 / p99)
// =========================================================================

fn bench_asup_handle_seq_latencies(rt: &Runtime, iters: usize) -> (u64, u64, u64, u64) {
    rt.block_on(async move {
        let handle = Runtime::current_handle().expect("current_handle");
        let mut lats = Vec::with_capacity(iters);
        let a0 = AllocSnapshot::now();
        for i in 0..iters {
            let t0 = Instant::now();
            let v = handle.spawn(async move { i }).await;
            let dt = t0.elapsed().as_nanos() as u64;
            black_box(v);
            lats.push(dt);
        }
        let da = AllocSnapshot::now().delta(a0);
        lats.sort_unstable();
        (
            percentile(&lats, 50.0),
            percentile(&lats, 99.0),
            da.allocs / iters as u64,
            da.bytes / iters as u64,
        )
    })
}

fn bench_asup_cx_seq_latencies(rt: &Runtime, iters: usize) -> (u64, u64, u64, u64) {
    rt.block_on(rt.handle().spawn(async move {
        let cx = Cx::current().expect("Cx::current");
        let mut lats = Vec::with_capacity(iters);
        let a0 = AllocSnapshot::now();
        for i in 0..iters {
            let t0 = Instant::now();
            let mut h = cx.spawn(move |_cx| async move { i }).expect("Cx::spawn");
            let v = h.join(&cx).await.expect("join");
            let dt = t0.elapsed().as_nanos() as u64;
            black_box(v);
            lats.push(dt);
        }
        let da = AllocSnapshot::now().delta(a0);
        lats.sort_unstable();
        (
            percentile(&lats, 50.0),
            percentile(&lats, 99.0),
            da.allocs / iters as u64,
            da.bytes / iters as u64,
        )
    }))
}

fn bench_tokio_seq_latencies(rt: &tokio::runtime::Runtime, iters: usize) -> (u64, u64, u64, u64) {
    rt.block_on(async move {
        let mut lats = Vec::with_capacity(iters);
        let a0 = AllocSnapshot::now();
        for i in 0..iters {
            let t0 = Instant::now();
            let v = tokio::spawn(async move { i }).await.expect("tokio join");
            let dt = t0.elapsed().as_nanos() as u64;
            black_box(v);
            lats.push(dt);
        }
        let da = AllocSnapshot::now().delta(a0);
        lats.sort_unstable();
        (
            percentile(&lats, 50.0),
            percentile(&lats, 99.0),
            da.allocs / iters as u64,
            da.bytes / iters as u64,
        )
    })
}

fn percentile(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((pct / 100.0) * (sorted.len() - 1) as f64).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

struct PairedStats {
    asup_ns_per_op_p50: f64,
    asup_ns_per_op_p99: f64,
    asup_spawn_ns_per_op_p50: f64,
    asup_join_ns_per_op_p50: f64,
    asup_allocs_per_op: f64,
    asup_bytes_per_op: f64,
    tokio_ns_per_op_p50: f64,
    tokio_ns_per_op_p99: f64,
    tokio_allocs_per_op: f64,
    tokio_bytes_per_op: f64,
    ratio_geomean: f64,
    ratio_ci95_lo: f64,
    ratio_ci95_hi: f64,
}

fn summarize_paired(asup: &[Sample], tok: &[Sample]) -> PairedStats {
    let mut a_ns: Vec<f64> = asup.iter().map(|s| s.total_ns as f64 / s.ops as f64).collect();
    let mut a_sp: Vec<f64> = asup.iter().map(|s| s.spawn_ns as f64 / s.ops as f64).collect();
    let mut a_jn: Vec<f64> = asup.iter().map(|s| s.join_ns as f64 / s.ops as f64).collect();
    let mut t_ns: Vec<f64> = tok.iter().map(|s| s.total_ns as f64 / s.ops as f64).collect();
    a_ns.sort_by(|x, y| x.total_cmp(y));
    a_sp.sort_by(|x, y| x.total_cmp(y));
    a_jn.sort_by(|x, y| x.total_cmp(y));
    t_ns.sort_by(|x, y| x.total_cmp(y));

    let pct_f64 = |v: &[f64], p: f64| -> f64 {
        let idx = ((p / 100.0) * (v.len() - 1) as f64).round() as usize;
        v[idx.min(v.len() - 1)]
    };

    let n = asup.len().min(tok.len());
    let log_ratios: Vec<f64> = (0..n)
        .map(|i| {
            let a = (asup[i].total_ns as f64 / asup[i].ops as f64).max(1e-9);
            let t = (tok[i].total_ns as f64 / tok[i].ops as f64).max(1e-9);
            (a / t).ln()
        })
        .collect();
    let mean_lr = log_ratios.iter().sum::<f64>() / n as f64;
    let var_lr = if n > 1 {
        log_ratios.iter().map(|x| (x - mean_lr).powi(2)).sum::<f64>() / (n - 1) as f64
    } else {
        0.0
    };
    let se_lr = (var_lr / n as f64).sqrt();
    // 95% t-critical approximation for df >= 10 (df=14 -> 2.145)
    let t_crit = match n.saturating_sub(1) {
        0..=1 => 12.706,
        2 => 4.303,
        3 => 3.182,
        4 => 2.776,
        5 => 2.571,
        6..=9 => 2.306,
        10..=15 => 2.145,
        _ => 2.045,
    };

    let a_allocs = asup.iter().map(|s| s.allocs as f64 / s.ops as f64).sum::<f64>() / n as f64;
    let a_bytes = asup.iter().map(|s| s.bytes as f64 / s.ops as f64).sum::<f64>() / n as f64;
    let t_allocs = tok.iter().map(|s| s.allocs as f64 / s.ops as f64).sum::<f64>() / n as f64;
    let t_bytes = tok.iter().map(|s| s.bytes as f64 / s.ops as f64).sum::<f64>() / n as f64;

    PairedStats {
        asup_ns_per_op_p50: pct_f64(&a_ns, 50.0),
        asup_ns_per_op_p99: pct_f64(&a_ns, 99.0),
        asup_spawn_ns_per_op_p50: pct_f64(&a_sp, 50.0),
        asup_join_ns_per_op_p50: pct_f64(&a_jn, 50.0),
        asup_allocs_per_op: a_allocs,
        asup_bytes_per_op: a_bytes,
        tokio_ns_per_op_p50: pct_f64(&t_ns, 50.0),
        tokio_ns_per_op_p99: pct_f64(&t_ns, 99.0),
        tokio_allocs_per_op: t_allocs,
        tokio_bytes_per_op: t_bytes,
        ratio_geomean: mean_lr.exp(),
        ratio_ci95_lo: (mean_lr - t_crit * se_lr).exp(),
        ratio_ci95_hi: (mean_lr + t_crit * se_lr).exp(),
    }
}

fn run_paired_cell(
    label: &str,
    rounds: usize,
    mut run_asup: impl FnMut() -> Sample,
    mut run_tokio: impl FnMut() -> Sample,
) {
    // Warmup 2 rounds before timed rounds.
    let _ = run_asup();
    let _ = run_tokio();
    let _ = run_tokio();
    let _ = run_asup();

    let mut asup_samples = Vec::with_capacity(rounds);
    let mut tok_samples = Vec::with_capacity(rounds);
    for r in 0..rounds {
        if r % 2 == 0 {
            asup_samples.push(run_asup());
            tok_samples.push(run_tokio());
        } else {
            tok_samples.push(run_tokio());
            asup_samples.push(run_asup());
        }
    }
    let st = summarize_paired(&asup_samples, &tok_samples);
    println!(
        "{label:<28} | asup p50={:>7.0}ns (sp={:>6.0} jn={:>6.0}) p99={:>7.0}ns alloc={:>4.1}/{:>5.0}B | tokio p50={:>6.0}ns p99={:>6.0}ns alloc={:>3.1}/{:>4.0}B | ratio={:>5.2}x [{:.2}x..{:.2}x]",
        st.asup_ns_per_op_p50,
        st.asup_spawn_ns_per_op_p50,
        st.asup_join_ns_per_op_p50,
        st.asup_ns_per_op_p99,
        st.asup_allocs_per_op,
        st.asup_bytes_per_op,
        st.tokio_ns_per_op_p50,
        st.tokio_ns_per_op_p99,
        st.tokio_allocs_per_op,
        st.tokio_bytes_per_op,
        st.ratio_geomean,
        st.ratio_ci95_lo,
        st.ratio_ci95_hi,
    );
}

fn main() {
    let rounds: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(15);
    let cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    println!("=== audit101-runtime-comparator (default features vs live pinned tokio 1.55.0) ===");
    println!("rounds={rounds} available_cpus={cpus} arch={}", std::env::consts::ARCH);
    println!();

    // Cold first-batch measurements on freshly created runtimes.
    println!("--- COLD FIRST-BATCH (fresh runtimes, N=500 empty tasks) ---");
    {
        let rt_a = asup_current();
        let cold_ah = bench_asup_handle_empty(&rt_a, 500);
        let rt_acx = asup_current();
        let cold_acx = bench_asup_cx_empty(&rt_acx, 500);
        let rt_t = tokio_current();
        let cold_t = bench_tokio_empty(&rt_t, 500);
        println!(
            "cold_1w_empty_handle: {:.0}ns/op (alloc={:.1}/{:.0}B) | cold_1w_empty_cx: {:.0}ns/op (alloc={:.1}/{:.0}B) | cold_1w_tokio: {:.0}ns/op (alloc={:.1}/{:.0}B)",
            cold_ah.total_ns as f64 / cold_ah.ops as f64,
            cold_ah.allocs as f64 / cold_ah.ops as f64,
            cold_ah.bytes as f64 / cold_ah.ops as f64,
            cold_acx.total_ns as f64 / cold_acx.ops as f64,
            cold_acx.allocs as f64 / cold_acx.ops as f64,
            cold_acx.bytes as f64 / cold_acx.ops as f64,
            cold_t.total_ns as f64 / cold_t.ops as f64,
            cold_t.allocs as f64 / cold_t.ops as f64,
            cold_t.bytes as f64 / cold_t.ops as f64,
        );
    }
    {
        let rt_a = asup_multi(4);
        let cold_ah = bench_asup_handle_empty(&rt_a, 500);
        let rt_acx = asup_multi(4);
        let cold_acx = bench_asup_cx_empty(&rt_acx, 500);
        let rt_t = tokio_multi(4);
        let cold_t = bench_tokio_empty(&rt_t, 500);
        println!(
            "cold_4w_empty_handle: {:.0}ns/op (alloc={:.1}/{:.0}B) | cold_4w_empty_cx: {:.0}ns/op (alloc={:.1}/{:.0}B) | cold_4w_tokio: {:.0}ns/op (alloc={:.1}/{:.0}B)",
            cold_ah.total_ns as f64 / cold_ah.ops as f64,
            cold_ah.allocs as f64 / cold_ah.ops as f64,
            cold_ah.bytes as f64 / cold_ah.ops as f64,
            cold_acx.total_ns as f64 / cold_acx.ops as f64,
            cold_acx.allocs as f64 / cold_acx.ops as f64,
            cold_acx.bytes as f64 / cold_acx.ops as f64,
            cold_t.total_ns as f64 / cold_t.ops as f64,
            cold_t.allocs as f64 / cold_t.ops as f64,
            cold_t.bytes as f64 / cold_t.ops as f64,
        );
    }
    println!();

    // Warmed paired cells — 1-worker (current_thread)
    println!("--- WARMED PAIRED: 1-WORKER (current_thread) ---");
    let asup_1 = asup_current();
    let tok_1 = tokio_current();
    run_paired_cell(
        "1w/empty/handle (N=1000)",
        rounds,
        || bench_asup_handle_empty(&asup_1, 1000),
        || bench_tokio_empty(&tok_1, 1000),
    );
    run_paired_cell(
        "1w/empty/cx (N=1000)",
        rounds,
        || bench_asup_cx_empty(&asup_1, 1000),
        || bench_tokio_empty(&tok_1, 1000),
    );
    run_paired_cell(
        "1w/yield8/handle (N=256)",
        rounds,
        || bench_asup_handle_yielding(&asup_1, 256, 8),
        || bench_tokio_yielding(&tok_1, 256, 8),
    );
    run_paired_cell(
        "1w/yield8/cx (N=256)",
        rounds,
        || bench_asup_cx_yielding(&asup_1, 256, 8),
        || bench_tokio_yielding(&tok_1, 256, 8),
    );
    run_paired_cell(
        "1w/chan_pingpong (M=1000)",
        rounds,
        || bench_asup_channel_bound(&asup_1, 1000),
        || bench_tokio_channel_bound(&tok_1, 1000),
    );
    run_paired_cell(
        "1w/cancelled/cx (N=256)",
        rounds,
        || bench_asup_cx_cancelled(&asup_1, 256),
        || bench_tokio_cancelled(&tok_1, 256),
    );

    println!();
    println!("--- WARMED PAIRED: 4-WORKER (multi_thread) ---");
    let asup_4 = asup_multi(4);
    let tok_4 = tokio_multi(4);
    run_paired_cell(
        "4w/empty/handle (N=1000)",
        rounds,
        || bench_asup_handle_empty(&asup_4, 1000),
        || bench_tokio_empty(&tok_4, 1000),
    );
    run_paired_cell(
        "4w/empty/cx (N=1000)",
        rounds,
        || bench_asup_cx_empty(&asup_4, 1000),
        || bench_tokio_empty(&tok_4, 1000),
    );
    run_paired_cell(
        "4w/yield8/handle (N=256)",
        rounds,
        || bench_asup_handle_yielding(&asup_4, 256, 8),
        || bench_tokio_yielding(&tok_4, 256, 8),
    );
    run_paired_cell(
        "4w/yield8/cx (N=256)",
        rounds,
        || bench_asup_cx_yielding(&asup_4, 256, 8),
        || bench_tokio_yielding(&tok_4, 256, 8),
    );
    run_paired_cell(
        "4w/chan_pingpong (M=1000)",
        rounds,
        || bench_asup_channel_bound(&asup_4, 1000),
        || bench_tokio_channel_bound(&tok_4, 1000),
    );
    run_paired_cell(
        "4w/cancelled/cx (N=256)",
        rounds,
        || bench_asup_cx_cancelled(&asup_4, 256),
        || bench_tokio_cancelled(&tok_4, 256),
    );

    println!();
    println!("--- SEQUENTIAL 1-AT-A-TIME SPAWN+JOIN LATENCY (N=2000) ---");
    let (ah1_50, ah1_99, ah1_a, ah1_b) = bench_asup_handle_seq_latencies(&asup_1, 2000);
    let (ac1_50, ac1_99, ac1_a, ac1_b) = bench_asup_cx_seq_latencies(&asup_1, 2000);
    let (t1_50, t1_99, t1_a, t1_b) = bench_tokio_seq_latencies(&tok_1, 2000);
    println!(
        "1w seq: asup_handle p50={ah1_50}ns p99={ah1_99}ns ({ah1_a}a/{ah1_b}B) | asup_cx p50={ac1_50}ns p99={ac1_99}ns ({ac1_a}a/{ac1_b}B) | tokio p50={t1_50}ns p99={t1_99}ns ({t1_a}a/{t1_b}B)"
    );
    let (ah4_50, ah4_99, ah4_a, ah4_b) = bench_asup_handle_seq_latencies(&asup_4, 2000);
    let (ac4_50, ac4_99, ac4_a, ac4_b) = bench_asup_cx_seq_latencies(&asup_4, 2000);
    let (t4_50, t4_99, t4_a, t4_b) = bench_tokio_seq_latencies(&tok_4, 2000);
    println!(
        "4w seq: asup_handle p50={ah4_50}ns p99={ah4_99}ns ({ah4_a}a/{ah4_b}B) | asup_cx p50={ac4_50}ns p99={ac4_99}ns ({ac4_a}a/{ac4_b}B) | tokio p50={t4_50}ns p99={t4_99}ns ({t4_a}a/{t4_b}B)"
    );
    let _ = Duration::from_secs(0);
    let _ = Arc::new(0u8);
}
