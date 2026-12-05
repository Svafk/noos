//! The Stoolap side of the measurement.

use std::path::Path;

use stoolap::{Database, Value};

use crate::data::{self, CREATED_AT};
use crate::{BATCH, Measurements, NEIGHBOURS, WARM_QUERIES, median, timed};

/// Every commit is synced to disk before it returns.
fn dsn(dir: &Path) -> String {
    format!("file://{}?sync_mode=full", dir.display())
}

fn text(error: stoolap::Error) -> String {
    error.to_string()
}

/// Loads `rows` rows, optionally builds the HNSW index, checkpoints, closes.
pub fn load(dir: &Path, dim: usize, rows: usize, hnsw: bool) -> Result<Measurements, String> {
    let db = Database::open(&dsn(dir)).map_err(text)?;
    db.execute(
        &format!(
            "CREATE TABLE memory_items (
                version_id INTEGER PRIMARY KEY,
                memory_key TEXT NOT NULL,
                kind TEXT NOT NULL,
                content TEXT NOT NULL,
                embedding VECTOR({dim}),
                provenance JSON,
                created_step INTEGER NOT NULL,
                retired_step INTEGER,
                created_at TIMESTAMP NOT NULL
            )"
        ),
        (),
    )
    .map_err(text)?;

    let insert = format!(
        "INSERT INTO memory_items
         (version_id, memory_key, kind, content, embedding, provenance, created_step, created_at)
         VALUES ($1, $2, 'semantic', $3, $4, $5, $6, '{CREATED_AT}')"
    );
    let ((), load_s) = timed(|| {
        let mut next = 1i64;
        while next <= rows as i64 {
            let mut tx = db.begin().map_err(text)?;
            for _ in 0..BATCH {
                if next > rows as i64 {
                    break;
                }
                let row = data::row(next, dim);
                tx.execute(
                    &insert,
                    (
                        row.version_id,
                        row.memory_key,
                        row.content,
                        Value::vector(row.embedding),
                        Value::json(row.provenance),
                        row.created_step,
                    ),
                )
                .map_err(text)?;
                next += 1;
            }
            tx.commit().map_err(text)?;
        }
        Ok(())
    })?;

    let mut measurements = vec![("load_s", load_s)];
    if hnsw {
        let (_, index_build_s) = timed(|| {
            db.execute(
                "CREATE INDEX idx_mem_emb ON memory_items(embedding) USING HNSW
                 WITH (m = 16, ef_construction = 200, ef_search = 64, metric = 'cosine')",
                (),
            )
            .map_err(text)
        })?;
        measurements.push(("index_build_s", index_build_s));
    }
    let (_, checkpoint_s) = timed(|| {
        db.query("PRAGMA checkpoint", ())
            .map_err(text)?
            .collect_vec()
            .map_err(text)
    })?;
    measurements.push(("checkpoint_s", checkpoint_s));
    let ((), close_s) = timed(|| db.close().map_err(text))?;
    measurements.push(("close_s", close_s));
    Ok(measurements)
}

fn nearest(db: &Database, dim: usize) -> Result<i64, String> {
    let rows = db
        .query(
            &format!(
                "SELECT version_id, VEC_DISTANCE_COSINE(embedding, $1) AS dist
                 FROM memory_items
                 WHERE retired_step IS NULL
                 ORDER BY dist
                 LIMIT {NEIGHBOURS}"
            ),
            (Value::vector(data::query_vector(dim)),),
        )
        .map_err(text)?
        .collect_vec()
        .map_err(text)?;
    if rows.len() != NEIGHBOURS {
        return Err(format!("{} neighbours, expected {NEIGHBOURS}", rows.len()));
    }
    rows[0].get::<i64>(0).map_err(text)
}

/// Opens the database, counts the rows and asks for nearest neighbours.
pub fn reopen(dir: &Path, dim: usize) -> Result<Measurements, String> {
    let (db, open_s) = timed(|| Database::open(&dsn(dir)).map_err(text))?;
    let (rows, count_s) = timed(|| {
        db.query_one::<i64, _>("SELECT COUNT(*) FROM memory_items", ())
            .map_err(text)
    })?;
    let (top, knn_first_s) = timed(|| nearest(&db, dim))?;
    let mut warm = Vec::new();
    for _ in 0..WARM_QUERIES {
        warm.push(timed(|| nearest(&db, dim))?.1);
    }
    db.close().map_err(text)?;
    Ok(vec![
        ("open_s", open_s),
        ("count_s", count_s),
        ("knn_first_s", knn_first_s),
        ("knn_warm_s", median(warm)),
        ("rows", rows as f64),
        ("knn_top", top as f64),
    ])
}
