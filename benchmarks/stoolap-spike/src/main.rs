//! Stoolap spike: executes the candidate PAS schema and queries against a real
//! Stoolap database and prints, for every probe, whether it worked and what the
//! engine answered.
//!
//! ```text
//! pas-stoolap-spike run <workdir>     run every probe, print a Markdown table
//! pas-stoolap-spike write <dir>       create, seed, checkpoint and close a database
//! pas-stoolap-spike verify <dir>      open a database, run PRAGMA verify, print its digest
//! ```
//!
//! `write` and `verify` exist so that a database written by a binary built for
//! one architecture can be opened by a binary built for another.

mod schema;

use std::path::Path;
use std::time::Duration;
use std::{env, fs, process, thread};

use stoolap::{Database, Params};

/// `Ok` holds what was observed, `Err` holds why the probe did not work.
type Outcome = Result<String, String>;

/// Rows of a result set, every value rendered as text.
type Table = Vec<Vec<String>>;

/// Collects one line per probe and prints them as a Markdown table.
struct Report {
    lines: Vec<(String, String, Outcome)>,
}

impl Report {
    fn new() -> Self {
        Self { lines: Vec::new() }
    }

    fn add(&mut self, id: &str, probe: &str, outcome: Outcome) {
        self.lines
            .push((id.to_string(), probe.to_string(), outcome));
    }

    fn print(&self) {
        println!("| ID | Probe | Result | Observed |");
        println!("| --- | --- | --- | --- |");
        for (id, probe, outcome) in &self.lines {
            let (result, detail) = match outcome {
                Ok(detail) => ("worked", detail),
                Err(detail) => ("did not work", detail),
            };
            println!("| {id} | {probe} | {result} | {} |", cell(detail));
        }
    }
}

/// Makes a string safe to place in a Markdown table cell.
fn cell(text: &str) -> String {
    let flat = text.replace('|', "\\|").replace(['\n', '\r'], " ");
    let mut short: String = flat.chars().take(400).collect();
    if flat.chars().count() > 400 {
        short.push('…');
    }
    short
}

fn exec<P: Params>(db: &Database, sql: &str, params: P) -> Result<i64, String> {
    db.execute(sql, params).map_err(|e| e.to_string())
}

fn query<P: Params>(db: &Database, sql: &str, params: P) -> Result<Table, String> {
    let rows = db.query(sql, params).map_err(|e| e.to_string())?;
    let mut table = Table::new();
    for row in rows {
        let row = row.map_err(|e| e.to_string())?;
        table.push(
            (0..row.len())
                .map(|i| {
                    row.get_value(i)
                        .map_or_else(|| "?".to_string(), ToString::to_string)
                })
                .collect(),
        );
    }
    Ok(table)
}

/// The first column of every row, joined with commas.
fn first_column(table: &Table) -> String {
    let values: Vec<&str> = table
        .iter()
        .map(|row| row.first().map_or("", String::as_str))
        .collect();
    values.join(",")
}

/// Passes when the first column of the result equals `expected`.
fn expect_first_column(result: Result<Table, String>, expected: &str) -> Outcome {
    let table = result?;
    let got = first_column(&table);
    if got == expected {
        Ok(format!("{} row(s): {got}", table.len()))
    } else {
        Err(format!(
            "expected {expected}, got {} row(s): {got}",
            table.len()
        ))
    }
}

/// Passes when the engine refused the statement.
fn expect_rejection(result: Result<i64, String>) -> Outcome {
    match result {
        Err(error) => Ok(format!("rejected: {error}")),
        Ok(count) => Err(format!(
            "accepted ({count} row(s)); the constraint is not enforced"
        )),
    }
}

/// A deterministic 384-dimension vector literal.
fn vector(seed: u32) -> String {
    let values: Vec<String> = (0..384u32)
        .map(|i| {
            let n = (seed
                .wrapping_mul(31)
                .wrapping_add(i.wrapping_mul(17 + seed)))
                % 97;
            format!("{:.4}", f64::from(n) / 97.0 - 0.5)
        })
        .collect();
    format!("[{}]", values.join(","))
}

fn dsn(dir: &Path) -> String {
    format!("file://{}", dir.display())
}

fn create_schema(db: &Database, report: &mut Report) {
    for (n, (label, statement)) in schema::SCHEMA.iter().enumerate() {
        let outcome = exec(db, statement, ()).map(|_| "created".to_string());
        report.add(&format!("S{}", n + 1), &format!("create {label}"), outcome);
    }
}

/// Inserts a fixed data set. Timestamps are literals so that two runs produce
/// the same logical content.
fn seed(db: &Database) -> Result<(), String> {
    const AT: &str = "2026-12-04 09:00:00";
    exec(
        db,
        &format!(
            "INSERT INTO agent_identity VALUES
             (1, 'did:example:agent-1', 'aabbcc', 'Spike agent', 1, 'stoolap 0.5.1', '{AT}')"
        ),
        (),
    )?;
    for step in [1041, 1042, 1043, 1310] {
        exec(
            db,
            &format!(
                "INSERT INTO journal_steps (step_id, idempotency_key, kind, fencing_epoch, started_at)
                 VALUES ({step}, 'step-{step}', 'tool_call', 7, '{AT}')"
            ),
            (),
        )?;
    }
    exec(
        db,
        &format!("INSERT INTO episodes (title, started_at) VALUES ('Purchase request', '{AT}')"),
        (),
    )?;
    exec(
        db,
        &format!(
            "INSERT INTO messages (episode_id, step_id, role, content, tool_call, created_at)
             VALUES (1, 1041, 'user', 'Order ten laptops', '{{\"tool\":\"erp.submit\"}}', '{AT}')"
        ),
        (),
    )?;
    // (key, created_step, retired_step, source_step, embedding seed; 0 = NULL embedding)
    let memories = [
        ("k1", 1041, "NULL", 1041, 1),
        ("k2", 1042, "NULL", 1042, 2),
        ("k3", 1043, "NULL", 1042, 0),
        ("k4", 1041, "1042", 1041, 4),
    ];
    for (key, created, retired, source, embedding) in memories {
        let embedding = if embedding == 0 {
            "NULL".to_string()
        } else {
            format!("'{}'", vector(embedding))
        };
        exec(
            db,
            &format!(
                "INSERT INTO memory_items
                 (memory_key, kind, content, embedding, embedding_model, provenance, confidence,
                  created_step, retired_step, created_at)
                 VALUES ('{key}', 'semantic', 'belief {key}', {embedding}, 'test-384',
                         '{{\"source_step\":\"{source}\"}}', 0.9, {created}, {retired}, '{AT}')"
            ),
            (),
        )?;
    }
    for (key, state) in [
        ("effect-a", "pending"),
        ("effect-b", "dispatched"),
        ("effect-c", "confirmed"),
    ] {
        exec(
            db,
            &format!(
                "INSERT INTO pending_effects
                 (step_id, idempotency_key, tool, request, state, fencing_epoch, updated_at)
                 VALUES (1042, '{key}', 'erp.submit', '{{\"amount\":10}}', '{state}', 7, '{AT}')"
            ),
            (),
        )?;
    }
    exec(
        db,
        "INSERT INTO capability_grants (capability, scope, granted_by, token_ref, granted_step)
         VALUES ('erp.submit', '{\"limit\":5000}', 'did:example:owner', 'keystore:erp', 1041)",
        (),
    )?;
    exec(
        db,
        &format!("INSERT INTO agent_lease VALUES (1, 'laptop-01', 7, 'suspended', '{AT}')"),
        (),
    )?;
    exec(
        db,
        &format!(
            "INSERT INTO migrations (from_device, fencing_epoch, last_step_id, engine_version, suspended_at)
             VALUES ('laptop-01', 7, 1310, 'stoolap 0.5.1', '{AT}')"
        ),
        (),
    )?;
    Ok(())
}

/// Every table, in key order, rendered as text.
fn dump(db: &Database) -> Result<String, String> {
    let mut text = String::new();
    for (table, key) in schema::TABLES {
        let rows = query(db, &format!("SELECT * FROM {table} ORDER BY {key}"), ())?;
        text.push_str(&format!("# {table} {}\n", rows.len()));
        for row in rows {
            text.push_str(&row.join("\t"));
            text.push('\n');
        }
    }
    Ok(text)
}

/// FNV-1a, 64 bit. It compares two dumps; it is not a cryptographic hash.
fn digest(text: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn copy_dir(from: &Path, to: &Path) -> Result<(usize, u64), String> {
    fs::create_dir_all(to).map_err(|e| e.to_string())?;
    let (mut files, mut bytes) = (0, 0);
    for entry in fs::read_dir(from).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let target = to.join(entry.file_name());
        if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
            let (f, b) = copy_dir(&entry.path(), &target)?;
            files += f;
            bytes += b;
        } else {
            bytes += fs::copy(entry.path(), &target).map_err(|e| e.to_string())?;
            files += 1;
        }
    }
    Ok((files, bytes))
}

/// Seconds-resolution UTC timestamp of the engine clock, as `AS OF TIMESTAMP` takes it.
fn engine_now(db: &Database) -> Result<String, String> {
    let now = query(db, "SELECT NOW()", ())?;
    let text = first_column(&now);
    let seconds: String = text.chars().take(19).collect();
    Ok(seconds.replace('T', " "))
}

const QUERY_A: &str = "SELECT memory_key, version_id, content,
        VEC_DISTANCE_COSINE(embedding, '{V}') AS dist
    FROM memory_items
    WHERE retired_step IS NULL
    ORDER BY dist
    LIMIT 20";

fn query_a(db: &Database) -> Result<Table, String> {
    query(db, &QUERY_A.replace("{V}", &vector(1)), ())
}

const CURRENT_BELIEFS: &str =
    "FROM memory_items {AS_OF} WHERE retired_step IS NULL ORDER BY memory_key";

fn beliefs(as_of: &str) -> String {
    format!(
        "SELECT memory_key {}",
        CURRENT_BELIEFS.replace("{AS_OF}", as_of)
    )
}

fn fresh_dir(dir: &Path) -> Result<(), String> {
    if dir.exists() {
        fs::remove_dir_all(dir).map_err(|e| e.to_string())?;
    }
    fs::create_dir_all(dir).map_err(|e| e.to_string())
}

fn run(workdir: &Path) -> Result<(), String> {
    let source = workdir.join("source");
    let copy = workdir.join("copy");
    fresh_dir(workdir)?;
    let db = Database::open(&dsn(&source)).map_err(|e| e.to_string())?;
    let mut report = Report::new();

    report.add(
        "V0",
        "engine version (SELECT VERSION())",
        query(&db, "SELECT VERSION()", ()).map(|t| first_column(&t)),
    );

    create_schema(&db, &mut report);
    report.add(
        "S13",
        "create idx_messages_episode (BTREE) on a foreign-key column",
        exec(&db, schema::INDEX_ON_FOREIGN_KEY, ()).map(|_| "created".to_string()),
    );
    report.add(
        "S14",
        "insert the seed rows",
        seed(&db).map(|()| "inserted".to_string()),
    );

    // The four constructs the paper evaluation could not confirm.
    report.add(
        "U1a",
        "table-level CHECK (id = 1) rejects a second lease row",
        expect_rejection(exec(
            &db,
            "INSERT INTO agent_lease VALUES (2, 'x', 1, 'active', '2026-12-04 09:00:00')",
            (),
        )),
    );
    report.add(
        "U1b",
        "table-level CHECK (status IN (...)) rejects an unknown status",
        expect_rejection(exec(
            &db,
            "INSERT INTO journal_steps (idempotency_key, kind, status, fencing_epoch, started_at)
             VALUES ('bad-status', 'tool_call', 'bogus', 7, '2026-12-04 09:00:00')",
            (),
        )),
    );
    report.add(
        "U1c",
        "DEFAULT 'started' together with CHECK",
        expect_first_column(
            query(
                &db,
                "SELECT status FROM journal_steps WHERE step_id = 1041",
                (),
            ),
            "started",
        ),
    );
    report.add(
        "U2a",
        "HNSW index on a nullable VECTOR column accepts a NULL embedding",
        expect_first_column(
            query(
                &db,
                "SELECT memory_key FROM memory_items WHERE embedding IS NULL",
                (),
            ),
            "k3",
        ),
    );
    report.add(
        "U2b",
        "EXPLAIN of query A (is the HNSW index used?)",
        query(
            &db,
            &format!("EXPLAIN {}", QUERY_A.replace("{V}", "[0.1]")),
            (),
        )
        .or_else(|_| {
            query(
                &db,
                &format!("EXPLAIN {}", QUERY_A.replace("{V}", &vector(1))),
                (),
            )
        })
        .map(|t| {
            t.iter()
                .map(|r| r.join(" "))
                .collect::<Vec<_>>()
                .join(" / ")
                .replace(&vector(1), "[…]")
        }),
    );

    // D runs first: its transaction id is the point in time that E goes back to.
    let txn = (|| -> Result<i64, String> {
        let mut tx = db.begin().map_err(|e| e.to_string())?;
        tx.execute(
            "UPDATE journal_steps
             SET engine_txn_id = CURRENT_TRANSACTION_ID(), status = 'committed'
             WHERE step_id = 1042",
            (),
        )
        .map_err(|e| e.to_string())?;
        let id = tx.id();
        tx.commit().map_err(|e| e.to_string())?;
        let stored = query(
            &db,
            "SELECT engine_txn_id FROM journal_steps WHERE step_id = 1042",
            (),
        )?;
        if first_column(&stored) == id.to_string() {
            Ok(id)
        } else {
            Err(format!(
                "stored {} but the transaction id was {id}",
                first_column(&stored)
            ))
        }
    })();
    report.add(
        "D",
        "record CURRENT_TRANSACTION_ID() with a step inside a transaction",
        txn.clone()
            .map(|id| format!("stored id {id} equals the transaction's id")),
    );
    let txn = txn.unwrap_or(-1);

    thread::sleep(Duration::from_millis(1100));
    let before_change = engine_now(&db)?;
    thread::sleep(Duration::from_millis(1100));

    report.add(
        "A",
        "semantic recall over current beliefs (VEC_DISTANCE_COSINE, ORDER BY, LIMIT)",
        query_a(&db).map(|t| {
            let rows: Vec<String> = t.iter().map(|r| format!("{}={}", r[0], r[3])).collect();
            format!("{} row(s), nearest first: {}", t.len(), rows.join(", "))
        }),
    );
    report.add(
        "B",
        "durable belief state before step 1042 (explicit history columns)",
        expect_first_column(
            query(
                &db,
                "SELECT memory_key, content, provenance FROM memory_items
                 WHERE created_step < 1042 AND (retired_step IS NULL OR retired_step >= 1042)
                 ORDER BY memory_key",
                (),
            ),
            "k1,k4",
        ),
    );
    report.add(
        "C",
        "retire memory derived from a poisoned source (JSON ->> in WHERE)",
        exec(
            &db,
            "UPDATE memory_items SET retired_step = 1310, retired_reason = 'poisoned-source'
             WHERE retired_step IS NULL AND provenance ->> 'source_step' = '1042'",
            (),
        )
        .and_then(|n| {
            if n == 2 {
                Ok("2 rows retired (k2, k3)".into())
            } else {
                Err(format!("{n} rows updated, expected 2"))
            }
        }),
    );
    exec(
        &db,
        &format!(
            "INSERT INTO memory_items (memory_key, kind, content, embedding, created_step, created_at)
             VALUES ('k5', 'semantic', 'belief k5', '{}', 1310, '2026-12-04 09:00:00')",
            vector(5)
        ),
        (),
    )?;

    let as_of_txn = format!("AS OF TRANSACTION {txn}");
    let as_of_time = format!("AS OF TIMESTAMP '{before_change}'");
    report.add(
        "E",
        "AS OF TRANSACTION <literal>: beliefs as they were before C",
        expect_first_column(query(&db, &beliefs(&as_of_txn), ()), "k1,k2,k3"),
    );
    let query_f = format!(
        "SELECT cur.memory_key FROM memory_items cur
         LEFT JOIN memory_items {as_of_time} old ON cur.version_id = old.version_id
         WHERE old.version_id IS NULL"
    );
    report.add(
        "F",
        "LEFT JOIN ... AS OF TIMESTAMP: rows added since a point in time",
        expect_first_column(query(&db, &query_f, ()), "k5"),
    );
    report.add(
        "G",
        "reconciliation worklist (state IN ('pending','dispatched'))",
        expect_first_column(
            query(
                &db,
                "SELECT idempotency_key, effect_id, tool, request FROM pending_effects
                 WHERE state IN ('pending','dispatched') ORDER BY effect_id",
                (),
            ),
            "effect-a,effect-b",
        ),
    );
    report.add(
        "H / U3",
        "UPDATE ... RETURNING: take the lease and read the new epoch",
        expect_first_column(
            query(
                &db,
                "UPDATE agent_lease
                 SET holder_device = 'edge-01', fencing_epoch = fencing_epoch + 1,
                     state = 'active', acquired_at = NOW()
                 WHERE id = 1 AND state = 'suspended'
                 RETURNING fencing_epoch",
                (),
            ),
            "8",
        ),
    );
    // The lease row is put back so that the logical content stays deterministic.
    exec(
        &db,
        "UPDATE agent_lease SET holder_device = 'laptop-01', fencing_epoch = 7,
             state = 'suspended', acquired_at = '2026-12-04 09:00:00' WHERE id = 1",
        (),
    )?;

    report.add(
        "U4a",
        "AS OF TRANSACTION $1 with a bound parameter",
        expect_first_column(
            query(&db, &beliefs("AS OF TRANSACTION $1"), (txn,)),
            "k1,k2,k3",
        ),
    );
    report.add(
        "U4b",
        "AS OF TIMESTAMP $1 with a bound parameter",
        expect_first_column(
            query(
                &db,
                &beliefs("AS OF TIMESTAMP $1"),
                (before_change.as_str(),),
            ),
            "k1,k2,k3",
        ),
    );

    // Does AS OF history survive a checkpoint and a close/reopen?
    report.add(
        "P1",
        "PRAGMA checkpoint",
        query(&db, "PRAGMA checkpoint", ()).map(|t| format!("{t:?}")),
    );
    report.add(
        "P2",
        "query E after PRAGMA checkpoint, same session",
        expect_first_column(query(&db, &beliefs(&as_of_txn), ()), "k1,k2,k3"),
    );
    report.add(
        "P3",
        "AS OF TIMESTAMP after PRAGMA checkpoint, same session",
        expect_first_column(query(&db, &beliefs(&as_of_time), ()), "k1,k2,k3"),
    );
    db.close().map_err(|e| e.to_string())?;
    drop(db);
    let db = Database::open(&dsn(&source)).map_err(|e| e.to_string())?;
    report.add(
        "P4",
        "query E after close and reopen",
        expect_first_column(query(&db, &beliefs(&as_of_txn), ()), "k1,k2,k3"),
    );
    report.add(
        "P5",
        "AS OF TIMESTAMP after close and reopen",
        expect_first_column(query(&db, &beliefs(&as_of_time), ()), "k1,k2,k3"),
    );
    report.add(
        "P6",
        "query B (explicit history) after close and reopen",
        expect_first_column(
            query(
                &db,
                "SELECT memory_key FROM memory_items
                 WHERE created_step < 1042 AND (retired_step IS NULL OR retired_step >= 1042)
                 ORDER BY memory_key",
                (),
            ),
            "k1,k4",
        ),
    );

    // Close, copy the directory, open the copy.
    let source_dump = dump(&db)?;
    report.add(
        "X1",
        "PRAGMA verify on the source",
        query(&db, "PRAGMA verify", ()).map(|t| format!("{t:?}")),
    );
    db.close().map_err(|e| e.to_string())?;
    drop(db);
    report.add(
        "X2",
        "copy the closed database directory",
        copy_dir(&source, &copy).map(|(files, bytes)| format!("{files} file(s), {bytes} bytes")),
    );
    match Database::open(&dsn(&copy)) {
        Ok(db) => {
            report.add("X3", "open the copy", Ok("opened".into()));
            report.add(
                "X4",
                "PRAGMA verify on the copy",
                query(&db, "PRAGMA verify", ()).map(|t| format!("{t:?}")),
            );
            report.add(
                "X5",
                "logical content of the copy equals the source",
                dump(&db).and_then(|d| {
                    if d == source_dump {
                        Ok(format!("identical, digest {}", digest(&d)))
                    } else {
                        Err(format!(
                            "differs: source {} copy {}",
                            digest(&source_dump),
                            digest(&d)
                        ))
                    }
                }),
            );
            report.add(
                "X6",
                "query A on the copy",
                expect_first_column(query_a(&db), "k1,k5"),
            );
            db.close().map_err(|e| e.to_string())?;
        }
        Err(error) => report.add("X3", "open the copy", Err(error.to_string())),
    }

    restart_without_checkpoint(&workdir.join("restart"), &mut report)?;
    live_copy(
        &workdir.join("live"),
        &workdir.join("live-copy"),
        &mut report,
    )?;

    report.print();
    Ok(())
}

/// Creates the schema and inserts the seed rows, failing on the first error.
fn create_and_seed(db: &Database) -> Result<(), String> {
    let mut report = Report::new();
    create_schema(db, &mut report);
    if let Some((id, probe, Err(error))) = report.lines.iter().find(|line| line.2.is_err()) {
        return Err(format!("{id} {probe}: {error}"));
    }
    seed(db)
}

/// Does a restart alone end `AS OF` history? The database is opened with
/// `checkpoint_on_close=off` and no checkpoint is requested, so the close
/// leaves the write-ahead log as it is.
fn restart_without_checkpoint(dir: &Path, report: &mut Report) -> Result<(), String> {
    let dsn = format!("{}?checkpoint_on_close=off", dsn(dir));
    let db = Database::open(&dsn).map_err(|e| e.to_string())?;
    create_and_seed(&db)?;
    let mut tx = db.begin().map_err(|e| e.to_string())?;
    tx.execute(
        "UPDATE journal_steps SET status = 'committed' WHERE step_id = 1042",
        (),
    )
    .map_err(|e| e.to_string())?;
    let txn = tx.id();
    tx.commit().map_err(|e| e.to_string())?;
    thread::sleep(Duration::from_millis(1100));
    let before_change = engine_now(&db)?;
    thread::sleep(Duration::from_millis(1100));
    exec(
        &db,
        "UPDATE memory_items SET retired_step = 1310
         WHERE retired_step IS NULL AND provenance ->> 'source_step' = '1042'",
        (),
    )?;

    let as_of_txn = format!("AS OF TRANSACTION {txn}");
    let as_of_time = format!("AS OF TIMESTAMP '{before_change}'");
    report.add(
        "R1",
        "AS OF TRANSACTION in the session, checkpoint_on_close=off, no checkpoint",
        expect_first_column(query(&db, &beliefs(&as_of_txn), ()), "k1,k2,k3"),
    );
    db.close().map_err(|e| e.to_string())?;
    drop(db);
    let db = Database::open(&dsn).map_err(|e| e.to_string())?;
    report.add(
        "R2",
        "committed rows are present after close and reopen without a checkpoint",
        expect_first_column(query(&db, &beliefs(""), ()), "k1"),
    );
    report.add(
        "R3",
        "AS OF TRANSACTION after close and reopen without a checkpoint",
        expect_first_column(query(&db, &beliefs(&as_of_txn), ()), "k1,k2,k3"),
    );
    report.add(
        "R4",
        "AS OF TIMESTAMP after close and reopen without a checkpoint",
        expect_first_column(query(&db, &beliefs(&as_of_time), ()), "k1,k2,k3"),
    );
    db.close().map_err(|e| e.to_string())
}

/// Runs this program's `verify` command on `dir` in a second process.
fn verify_in_second_process(dir: &Path) -> Result<String, String> {
    let program = env::current_exe().map_err(|e| e.to_string())?;
    let output = process::Command::new(program)
        .arg("verify")
        .arg(dir)
        .output()
        .map_err(|e| e.to_string())?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
}

/// What happens when a database that is still open is opened a second time,
/// or copied and the copy opened?
fn live_copy(source: &Path, copy: &Path, report: &mut Report) -> Result<(), String> {
    let db = Database::open(&dsn(source)).map_err(|e| e.to_string())?;
    create_and_seed(&db)?;
    let source_dump = dump(&db)?;

    report.add(
        "L1",
        "a second process is refused while the first holds the database open",
        match verify_in_second_process(source) {
            Err(error) => Ok(format!("refused: {error}")),
            Ok(_) => Err("the second process opened the database".to_string()),
        },
    );
    report.add(
        "L2",
        "copy the directory while the database is open, nothing checkpointed",
        copy_dir(source, copy).map(|(files, bytes)| format!("{files} file(s), {bytes} bytes")),
    );
    report.add(
        "L3",
        "a second process opens the copy while the source is still open",
        verify_in_second_process(copy).map(|out| {
            let digest_line = out.lines().next().unwrap_or("").to_string();
            let all_ok = out.matches("\"ok\"").count();
            format!("opened; {digest_line}; PRAGMA verify: {all_ok} table(s) ok")
        }),
    );
    report.add(
        "L4",
        "logical content of the live copy equals the source",
        Database::open(&dsn(copy))
            .map_err(|e| e.to_string())
            .and_then(|copy_db| {
                let copy_dump = dump(&copy_db);
                copy_db.close().map_err(|e| e.to_string())?;
                let copy_dump = copy_dump?;
                if copy_dump == source_dump {
                    Ok(format!("identical, digest {}", digest(&copy_dump)))
                } else {
                    Err(format!(
                        "differs: source {} copy {}",
                        digest(&source_dump),
                        digest(&copy_dump)
                    ))
                }
            }),
    );
    db.close().map_err(|e| e.to_string())
}

fn write(dir: &Path) -> Result<(), String> {
    fresh_dir(dir)?;
    let db = Database::open(&dsn(dir)).map_err(|e| e.to_string())?;
    create_and_seed(&db)?;
    query(&db, "PRAGMA checkpoint", ())?;
    println!("arch {} digest {}", env::consts::ARCH, digest(&dump(&db)?));
    db.close().map_err(|e| e.to_string())
}

fn verify(dir: &Path) -> Result<(), String> {
    let db = Database::open(&dsn(dir)).map_err(|e| e.to_string())?;
    println!("arch {} digest {}", env::consts::ARCH, digest(&dump(&db)?));
    println!("verify {:?}", query(&db, "PRAGMA verify", ())?);
    println!("query A {}", first_column(&query_a(&db)?));
    db.close().map_err(|e| e.to_string())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match args.as_slice() {
        [command, dir] if command == "run" => run(Path::new(dir)),
        [command, dir] if command == "write" => write(Path::new(dir)),
        [command, dir] if command == "verify" => verify(Path::new(dir)),
        _ => Err("usage: pas-stoolap-spike run|write|verify <absolute directory>".to_string()),
    };
    if let Err(error) = result {
        eprintln!("error: {error}");
        process::exit(1);
    }
}
