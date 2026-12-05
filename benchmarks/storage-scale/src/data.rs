//! The data set: deterministic rows, the same for both engines.

/// One row of the memory table.
pub struct MemoryRow {
    /// The primary key, starting at 1.
    pub version_id: i64,
    /// The stable logical identifier of the memory.
    pub memory_key: String,
    /// About a hundred bytes of text.
    pub content: String,
    /// The embedding.
    pub embedding: Vec<f32>,
    /// Provenance, as JSON text.
    pub provenance: String,
    /// The journal step that created the row.
    pub created_step: i64,
}

/// The timestamp every row carries.
pub const CREATED_AT: &str = "2026-12-04 09:00:00";

/// The embedding of row `version_id`: `dim` values in [-1, 1) from a
/// xorshift generator seeded by the row number.
pub fn embedding(version_id: i64, dim: usize) -> Vec<f32> {
    let mut state = (version_id as u64)
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(0x2545_f491_4f6c_dd1d)
        | 1;
    (0..dim)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            // 24 random bits, exactly representable in an f32.
            ((state >> 40) as f32) / 8_388_608.0 - 1.0
        })
        .collect()
}

/// Row `version_id` of the data set.
pub fn row(version_id: i64, dim: usize) -> MemoryRow {
    MemoryRow {
        version_id,
        memory_key: format!("memory-{version_id:08}"),
        content: format!(
            "Belief {version_id}: the supplier confirmed the delivery window and the unit price for order {version_id}."
        ),
        embedding: embedding(version_id, dim),
        provenance: format!(
            "{{\"source_step\":\"{}\",\"trust\":\"tool\"}}",
            version_id / 4 + 1
        ),
        created_step: version_id / 4 + 1,
    }
}

/// The vector every nearest-neighbour query asks about: row 1's own
/// embedding, so the nearest neighbour is known to be row 1.
pub fn query_vector(dim: usize) -> Vec<f32> {
    embedding(1, dim)
}

/// The cosine distance between two vectors.
pub fn cosine_distance(a: &[f32], b: &[f32]) -> f32 {
    let (mut dot, mut norm_a, mut norm_b) = (0.0f32, 0.0f32, 0.0f32);
    for (x, y) in a.iter().zip(b) {
        dot += x * y;
        norm_a += x * x;
        norm_b += y * y;
    }
    1.0 - dot / (norm_a.sqrt() * norm_b.sqrt())
}
