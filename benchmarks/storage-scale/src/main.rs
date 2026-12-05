//! Storage scale measurement: one memory table with vectors, loaded into
//! Stoolap and into SQLite, then checkpointed, closed and opened again.
//!
//! ```text
//! pas-storage-scale all <workdir> [rows]      measure everything, print Markdown
//! pas-storage-scale load <case> <dim> <rows> <dir>
//! pas-storage-scale reopen <case> <dim> <dir>
//! ```
//!
//! `all` runs every `load` and `reopen` in a process of its own, under
//! `/usr/bin/time`, so that the time to open a database and the peak memory
//! of each phase are not affected by an earlier phase.
//!
//! Cases:
//!
//! - `stoolap-plain`: Stoolap, no vector index;
//! - `stoolap-hnsw`: Stoolap, HNSW index created after the rows are loaded;
//! - `sqlite`: SQLite, vectors stored as BLOBs. SQLite has no vector index;
//!   nearest neighbours are found by reading every row.

mod data;
mod sqlite;
mod stoolap_engine;

use std::path::Path;
use std::time::Instant;
use std::{env, fs, process};

/// The rows inserted per transaction, in both engines.
pub const BATCH: usize = 1000;
/// How many nearest neighbours a query asks for.
pub const NEIGHBOURS: usize = 20;
/// How many nearest-neighbour queries follow the first one.
pub const WARM_QUERIES: usize = 5;

const CASES: [&str; 3] = ["stoolap-plain", "stoolap-hnsw", "sqlite"];
const DIMENSIONS: [usize; 2] = [384, 1024];

/// Named measurements of one phase, in the order they were taken.
pub type Measurements = Vec<(&'static str, f64)>;

/// Runs `step` and returns its result with the seconds it took.
pub fn timed<T>(step: impl FnOnce() -> Result<T, String>) -> Result<(T, f64), String> {
    let start = Instant::now();
    let value = step()?;
    Ok((value, start.elapsed().as_secs_f64()))
}

/// The median of the given values.
pub fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

fn dir_bytes(path: &Path) -> Result<u64, String> {
    let meta = fs::metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_dir() {
        return Ok(meta.len());
    }
    let mut total = 0;
    for entry in fs::read_dir(path).map_err(|e| e.to_string())? {
        total += dir_bytes(&entry.map_err(|e| e.to_string())?.path())?;
    }
    Ok(total)
}

fn load(case: &str, dim: usize, rows: usize, dir: &Path) -> Result<Measurements, String> {
    if dir.exists() {
        fs::remove_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let mut measurements = match case {
        "stoolap-plain" => stoolap_engine::load(dir, dim, rows, false)?,
        "stoolap-hnsw" => stoolap_engine::load(dir, dim, rows, true)?,
        "sqlite" => sqlite::load(dir, dim, rows)?,
        _ => return Err(format!("unknown case {case}")),
    };
    measurements.push(("disk_bytes", dir_bytes(dir)? as f64));
    Ok(measurements)
}

fn reopen(case: &str, dim: usize, dir: &Path) -> Result<Measurements, String> {
    match case {
        "stoolap-plain" | "stoolap-hnsw" => stoolap_engine::reopen(dir, dim),
        "sqlite" => sqlite::reopen(dir, dim),
        _ => Err(format!("unknown case {case}")),
    }
}

/// Runs this program with `args` under `/usr/bin/time` and returns the
/// measurements it printed, with the peak resident set size added.
fn run_child(args: &[String]) -> Result<Measurements, String> {
    let program = env::current_exe().map_err(|e| e.to_string())?;
    let flag = if cfg!(target_os = "macos") {
        "-l"
    } else {
        "-v"
    };
    let output = process::Command::new("/usr/bin/time")
        .arg(flag)
        .arg(program)
        .args(args)
        .output()
        .map_err(|e| format!("/usr/bin/time: {e}"))?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        return Err(format!("{args:?} failed: {stderr}"));
    }
    let mut measurements = Measurements::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        if let Some((name, value)) = line.split_once('=') {
            let name = NAMES
                .iter()
                .find(|known| **known == name)
                .ok_or_else(|| format!("unknown measurement {name}"))?;
            let value = value.parse().map_err(|_| format!("bad value in {line}"))?;
            measurements.push((name, value));
        }
    }
    measurements.push(("peak_rss_bytes", peak_rss(&stderr)?));
    Ok(measurements)
}

/// Every measurement a child may print.
const NAMES: [&str; 11] = [
    "load_s",
    "index_build_s",
    "checkpoint_s",
    "close_s",
    "disk_bytes",
    "open_s",
    "count_s",
    "knn_first_s",
    "knn_warm_s",
    "rows",
    "knn_top",
];

/// Reads the peak resident set size from the output of `/usr/bin/time`.
fn peak_rss(stderr: &str) -> Result<f64, String> {
    for line in stderr.lines() {
        let line = line.trim();
        // macOS: "<bytes>  maximum resident set size"
        if let Some(bytes) = line.strip_suffix("maximum resident set size") {
            return bytes.trim().parse().map_err(|_| line.to_string());
        }
        // GNU time: "Maximum resident set size (kbytes): <n>"
        if let Some(kbytes) = line.strip_prefix("Maximum resident set size (kbytes):") {
            let kbytes: f64 = kbytes.trim().parse().map_err(|_| line.to_string())?;
            return Ok(kbytes * 1024.0);
        }
    }
    Err("no peak resident set size in the output of /usr/bin/time".to_string())
}

fn get(measurements: &Measurements, name: &str) -> Option<f64> {
    measurements
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, value)| *value)
}

fn seconds(measurements: &Measurements, name: &str) -> String {
    get(measurements, name).map_or_else(|| "n/a".to_string(), |v| format!("{v:.3}"))
}

fn megabytes(measurements: &Measurements, name: &str) -> String {
    get(measurements, name).map_or_else(|| "n/a".to_string(), |v| format!("{:.1}", v / 1e6))
}

fn all(workdir: &Path, rows: usize) -> Result<(), String> {
    fs::create_dir_all(workdir).map_err(|e| e.to_string())?;
    println!(
        "| Case | Dim | Rows | Load s | HNSW build s | Checkpoint s | Close s | Disk MB | Load peak RSS MB | Open s | Count s | First k-NN s | Warm k-NN s | Reopen peak RSS MB |"
    );
    println!(
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"
    );
    for dim in DIMENSIONS {
        let mut answers = Vec::new();
        for case in CASES {
            let dir = workdir.join(format!("{case}-{dim}"));
            let dir_text = dir.display().to_string();
            let loaded = run_child(&[
                "load".into(),
                case.into(),
                dim.to_string(),
                rows.to_string(),
                dir_text.clone(),
            ])?;
            let reopened = run_child(&["reopen".into(), case.into(), dim.to_string(), dir_text])?;
            println!(
                "| {case} | {dim} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                get(&reopened, "rows").unwrap_or(-1.0),
                seconds(&loaded, "load_s"),
                seconds(&loaded, "index_build_s"),
                seconds(&loaded, "checkpoint_s"),
                seconds(&loaded, "close_s"),
                megabytes(&loaded, "disk_bytes"),
                megabytes(&loaded, "peak_rss_bytes"),
                seconds(&reopened, "open_s"),
                seconds(&reopened, "count_s"),
                seconds(&reopened, "knn_first_s"),
                seconds(&reopened, "knn_warm_s"),
                megabytes(&reopened, "peak_rss_bytes"),
            );
            answers.push((case, get(&reopened, "knn_top")));
            fs::remove_dir_all(&dir).map_err(|e| e.to_string())?;
        }
        // The query vector is row 1's own vector, so every case must find row 1.
        if let Some((case, top)) = answers.iter().find(|(_, top)| *top != Some(1.0)) {
            return Err(format!(
                "{case} at {dim}: nearest neighbour was {top:?}, expected row 1"
            ));
        }
    }
    Ok(())
}

fn print(measurements: Measurements) {
    for (name, value) in measurements {
        println!("{name}={value}");
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let number = |text: &str| {
        text.parse::<usize>()
            .map_err(|_| format!("not a number: {text}"))
    };
    let result = match words.as_slice() {
        ["all", dir] => all(Path::new(dir), 100_000),
        ["all", dir, rows] => number(rows).and_then(|rows| all(Path::new(dir), rows)),
        ["load", case, dim, rows, dir] => number(dim)
            .and_then(|dim| Ok((dim, number(rows)?)))
            .and_then(|(dim, rows)| load(case, dim, rows, Path::new(dir)))
            .map(print),
        ["reopen", case, dim, dir] => number(dim)
            .and_then(|dim| reopen(case, dim, Path::new(dir)))
            .map(print),
        _ => Err("usage: pas-storage-scale all <absolute workdir> [rows]".to_string()),
    };
    if let Err(error) = result {
        eprintln!("error: {error}");
        process::exit(1);
    }
}
