-- Postgres 16 schema for the live-lecture control plane.
-- Reference design: sharded heartbeat buckets, composite keyset index,
-- watermarked attendance segments. Baseline keeps one hot viewer row.

CREATE TABLE IF NOT EXISTS streams (
    id BIGINT PRIMARY KEY,
    title TEXT NOT NULL
);

-- Baseline hot row (one UPDATE per heartbeat, lock contention at 40k).
CREATE TABLE IF NOT EXISTS viewer_counts (
    stream_id BIGINT PRIMARY KEY REFERENCES streams(id),
    viewer_count BIGINT NOT NULL DEFAULT 0
);

-- Reference: 16 shard buckets per stream, batched upserts.
CREATE TABLE IF NOT EXISTS heartbeat_shards (
    stream_id BIGINT NOT NULL REFERENCES streams(id),
    shard SMALLINT NOT NULL CHECK (shard BETWEEN 0 AND 15),
    user_id BIGINT NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (stream_id, shard, user_id)
);

CREATE TABLE IF NOT EXISTS qa_posts (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    stream_id BIGINT NOT NULL REFERENCES streams(id),
    author_id BIGINT NOT NULL,
    body TEXT NOT NULL,
    pinned BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL,
    upvotes BIGINT NOT NULL DEFAULT 0
);

-- Keyset pagination index: page cost is independent of depth.
CREATE INDEX IF NOT EXISTS idx_qa_keyset
    ON qa_posts (stream_id, pinned DESC, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS attendance_segments (
    stream_id BIGINT NOT NULL REFERENCES streams(id),
    user_id BIGINT NOT NULL,
    seg_start DOUBLE PRECISION NOT NULL,
    seg_end DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (stream_id, user_id, seg_start)
);

CREATE TABLE IF NOT EXISTS rollup_watermarks (
    stream_id BIGINT PRIMARY KEY REFERENCES streams(id),
    watermark DOUBLE PRECISION NOT NULL DEFAULT 0
);
