//! The candidate PAS schema, one statement per entry, in creation order.

/// `(label, statement)` pairs. Each statement is executed and reported on its own.
pub const SCHEMA: &[(&str, &str)] = &[
    (
        "agent_identity",
        "CREATE TABLE agent_identity (
            id INTEGER PRIMARY KEY,
            agent_did TEXT NOT NULL UNIQUE,
            public_key_hex TEXT NOT NULL,
            display_name TEXT,
            pas_schema_version INTEGER NOT NULL,
            engine_version TEXT NOT NULL,
            created_at TIMESTAMP NOT NULL,
            CHECK (id = 1)
        )",
    ),
    (
        "journal_steps",
        "CREATE TABLE journal_steps (
            step_id INTEGER PRIMARY KEY AUTO_INCREMENT,
            idempotency_key TEXT NOT NULL UNIQUE,
            kind TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'started',
            fencing_epoch INTEGER NOT NULL,
            engine_txn_id INTEGER,
            input JSON,
            output JSON,
            prev_hash_hex TEXT,
            row_hash_hex TEXT,
            started_at TIMESTAMP NOT NULL,
            finished_at TIMESTAMP,
            CHECK (status IN ('started','committed','failed','compensated'))
        )",
    ),
    (
        "episodes",
        "CREATE TABLE episodes (
            episode_id INTEGER PRIMARY KEY AUTO_INCREMENT,
            title TEXT,
            started_at TIMESTAMP NOT NULL,
            ended_at TIMESTAMP
        )",
    ),
    (
        "messages",
        "CREATE TABLE messages (
            message_id INTEGER PRIMARY KEY AUTO_INCREMENT,
            episode_id INTEGER NOT NULL REFERENCES episodes(episode_id),
            step_id INTEGER NOT NULL REFERENCES journal_steps(step_id),
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            tool_call JSON,
            created_at TIMESTAMP NOT NULL
        )",
    ),
    (
        "memory_items",
        "CREATE TABLE memory_items (
            version_id INTEGER PRIMARY KEY AUTO_INCREMENT,
            memory_key TEXT NOT NULL,
            kind TEXT NOT NULL,
            content TEXT NOT NULL,
            embedding VECTOR(384),
            embedding_model TEXT,
            provenance JSON,
            confidence FLOAT,
            created_step INTEGER NOT NULL REFERENCES journal_steps(step_id),
            retired_step INTEGER REFERENCES journal_steps(step_id),
            retired_reason TEXT,
            created_at TIMESTAMP NOT NULL
        )",
    ),
    (
        "idx_mem_key (BTREE)",
        "CREATE INDEX idx_mem_key ON memory_items(memory_key) USING BTREE",
    ),
    (
        "idx_mem_emb (HNSW, nullable column)",
        "CREATE INDEX idx_mem_emb ON memory_items(embedding) USING HNSW
            WITH (m = 16, ef_construction = 200, ef_search = 64, metric = 'cosine')",
    ),
    (
        "pending_effects",
        "CREATE TABLE pending_effects (
            effect_id INTEGER PRIMARY KEY AUTO_INCREMENT,
            step_id INTEGER NOT NULL REFERENCES journal_steps(step_id),
            idempotency_key TEXT NOT NULL UNIQUE,
            tool TEXT NOT NULL,
            request JSON NOT NULL,
            state TEXT NOT NULL DEFAULT 'pending',
            attempt INTEGER NOT NULL DEFAULT 0,
            fencing_epoch INTEGER NOT NULL,
            response JSON,
            updated_at TIMESTAMP NOT NULL,
            CHECK (state IN ('pending','dispatched','confirmed','failed','abandoned'))
        )",
    ),
    (
        "idx_effects_state (BITMAP)",
        "CREATE INDEX idx_effects_state ON pending_effects(state) USING BITMAP",
    ),
    (
        "capability_grants",
        "CREATE TABLE capability_grants (
            grant_id INTEGER PRIMARY KEY AUTO_INCREMENT,
            capability TEXT NOT NULL,
            scope JSON,
            granted_by TEXT NOT NULL,
            device_binding TEXT,
            token_ref TEXT,
            granted_step INTEGER NOT NULL REFERENCES journal_steps(step_id),
            revoked_step INTEGER REFERENCES journal_steps(step_id),
            expires_at TIMESTAMP
        )",
    ),
    (
        "agent_lease",
        "CREATE TABLE agent_lease (
            id INTEGER PRIMARY KEY,
            holder_device TEXT NOT NULL,
            fencing_epoch INTEGER NOT NULL,
            state TEXT NOT NULL,
            acquired_at TIMESTAMP NOT NULL,
            CHECK (id = 1)
        )",
    ),
    (
        "migrations",
        "CREATE TABLE migrations (
            migration_id INTEGER PRIMARY KEY AUTO_INCREMENT,
            from_device TEXT NOT NULL,
            to_device TEXT,
            fencing_epoch INTEGER NOT NULL,
            last_step_id INTEGER NOT NULL REFERENCES journal_steps(step_id),
            bundle_sha256_hex TEXT,
            engine_version TEXT NOT NULL,
            suspended_at TIMESTAMP NOT NULL,
            resumed_at TIMESTAMP
        )",
    ),
];

/// The one statement of the paper schema that Stoolap refuses: a foreign-key
/// column already carries an index, and a column takes one index.
pub const INDEX_ON_FOREIGN_KEY: &str =
    "CREATE INDEX idx_messages_episode ON messages(episode_id) USING BTREE";

/// Every table of the schema with the column that orders its rows.
pub const TABLES: &[(&str, &str)] = &[
    ("agent_identity", "id"),
    ("journal_steps", "step_id"),
    ("episodes", "episode_id"),
    ("messages", "message_id"),
    ("memory_items", "version_id"),
    ("pending_effects", "effect_id"),
    ("capability_grants", "grant_id"),
    ("agent_lease", "id"),
    ("migrations", "migration_id"),
];
