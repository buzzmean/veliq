CREATE TABLE IF NOT EXISTS isolated_pilot_grants (
 id text PRIMARY KEY,
 operation text NOT NULL UNIQUE,
 fingerprint text NOT NULL,
 node_id text NOT NULL,
 device_id text NOT NULL REFERENCES devices(id),
 document jsonb NOT NULL,
 expires_at timestamptz NOT NULL,
 issued boolean NOT NULL DEFAULT false,
 revoked boolean NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS isolated_pilot_node_expiry ON isolated_pilot_grants(node_id,expires_at);
