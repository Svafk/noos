//! The SQLite side of the measurement.
//!
//! Vectors are BLOBs of little-endian `f32`. SQLite has no vector index, so a
//! nearest-neighbour query reads every current row and ranks them here.

use std::fs;
use std::path::Path;

use rusqlite::{Connection, params};

use crate::data::{self, CREATED_AT};
use crate::{BATCH, Measurements, NEIGHBOURS, WARM_QUERIES, median, timed};

fn text(error: rusqlite::Error) -> String {
    error.to_string()
}

/// Opens the database with every commit and checkpoint synced to disk.
///
/// `fullfsync` makes SQLite use `F_FULLFSYNC` on macOS, which is what the
/// Rust standard library's `sync_all` does there; it has no effect on other
/// systems.
///
/// Automatic checkpoints are turned off, so that the write-ahead log is
/// moved into the database file by the one checkpoint that is timed, as in
/// the Stoolap case. With SQLite's default (a checkpoint every 1000 pages)
/// that work happens during the load and the explicit checkpoint finds
/// nothing to do.
fn open(dir: &Path) -> Result<Connection, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let connection = Connection::open(dir.join("pas.sqlite")).map_err(text)?;
    connection
        .pragma_update(None, "journal_mode", "WAL")
        .map_err(text)?;
    connection
        .pragma_update(None, "synchronous", "FULL")
        .map_err(text)?;
    connection
        .pragma_update(None, "fullfsync", "ON")
        .map_err(text)?;
    connection
        .pragma_update(None, "checkpoint_fullfsync", "ON")
        .map_err(text)?;
    connection
        .pragma_update(None, "wal_autocheckpoint", 0)
        .map_err(text)?;
    Ok(connection)
}

fn to_blob(vector: &[f32]) -> Vec<u8> {
    vector
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

fn from_blob(blob: &[u8]) -> Vec<f32> {
    blob.as_chunks::<4>()
        .0
        .iter()
        .map(|bytes| f32::from_le_bytes(*bytes))
        .collect()
}

/// Loads `rows` rows, checkpoints, closes.
pub fn load(dir: &Path, dim: usize, rows: usize) -> Result<Measurements, String> {
    let mut connection = open(dir)?;
    connection
        .execute_batch(
            "CREATE TABLE memory_items (
                version_id INTEGER PRIMARY KEY,
                memory_key TEXT NOT NULL,
                kind TEXT NOT NULL,
                content TEXT NOT NULL,
                embedding BLOB,
                provenance TEXT,
                created_step INTEGER NOT NULL,
                retired_step INTEGER,
                created_at TEXT NOT NULL
            )",
        )
        .map_err(text)?;

    let ((), load_s) = timed(|| {
        let mut next = 1i64;
        while next <= rows as i64 {
            let tx = connection.transaction().map_err(text)?;
            {
                let mut insert = tx
                    .prepare_cached(
                        "INSERT INTO memory_items
                         (version_id, memory_key, kind, content, embedding, provenance,
                          created_step, created_at)
                         VALUES (?1, ?2, 'semantic', ?3, ?4, ?5, ?6, ?7)",
                    )
                    .map_err(text)?;
                for _ in 0..BATCH {
                    if next > rows as i64 {
                        break;
                    }
                    let row = data::row(next, dim);
                    insert
                        .execute(params![
                            row.version_id,
                            row.memory_key,
                            row.content,
                            to_blob(&row.embedding),
                            row.provenance,
                            row.created_step,
                            CREATED_AT,
                        ])
                        .map_err(text)?;
                    next += 1;
                }
            }
            tx.commit().map_err(text)?;
        }
        Ok(())
    })?;

    let ((), checkpoint_s) = timed(|| {
        let (busy, log_frames, checkpointed): (i64, i64, i64) = connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .map_err(text)?;
        // After a TRUNCATE checkpoint SQLite reports zero frames for both.
        if busy == 0 && log_frames == checkpointed {
            Ok(())
        } else {
            Err(format!(
                "SQLite checkpoint: busy={busy}, {checkpointed} of {log_frames} frames"
            ))
        }
    })?;
    let ((), close_s) = timed(|| connection.close().map_err(|(_, error)| text(error)))?;
    Ok(vec![
        ("load_s", load_s),
        ("checkpoint_s", checkpoint_s),
        ("close_s", close_s),
    ])
}

fn nearest(connection: &Connection, dim: usize) -> Result<i64, String> {
    let query = data::query_vector(dim);
    let mut statement = connection
        .prepare_cached("SELECT version_id, embedding FROM memory_items WHERE retired_step IS NULL")
        .map_err(text)?;
    let mut rows = statement.query([]).map_err(text)?;
    let mut ranked: Vec<(f32, i64)> = Vec::new();
    while let Some(row) = rows.next().map_err(text)? {
        let id: i64 = row.get(0).map_err(text)?;
        let blob = row
            .get_ref(1)
            .map_err(text)?
            .as_blob()
            .map_err(|e| e.to_string())?;
        ranked.push((data::cosine_distance(&query, &from_blob(blob)), id));
    }
    ranked.sort_by(|a, b| a.0.total_cmp(&b.0));
    ranked.truncate(NEIGHBOURS);
    ranked
        .first()
        .map(|(_, id)| *id)
        .ok_or_else(|| "no rows".to_string())
}

/// Opens the database, counts the rows and asks for nearest neighbours.
pub fn reopen(dir: &Path, dim: usize) -> Result<Measurements, String> {
    let (connection, open_s) = timed(|| open(dir))?;
    let (rows, count_s) = timed(|| {
        connection
            .query_row("SELECT COUNT(*) FROM memory_items", [], |row| {
                row.get::<_, i64>(0)
            })
            .map_err(text)
    })?;
    let (top, knn_first_s) = timed(|| nearest(&connection, dim))?;
    let mut warm = Vec::new();
    for _ in 0..WARM_QUERIES {
        warm.push(timed(|| nearest(&connection, dim))?.1);
    }
    Ok(vec![
        ("open_s", open_s),
        ("count_s", count_s),
        ("knn_first_s", knn_first_s),
        ("knn_warm_s", median(warm)),
        ("rows", rows as f64),
        ("knn_top", top as f64),
    ])
}
