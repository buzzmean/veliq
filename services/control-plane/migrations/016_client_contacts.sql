-- Additive, opt-in telemetry. No request URLs, payloads, addresses or credentials.
CREATE TABLE IF NOT EXISTS client_contact_history (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    observed_at timestamptz NOT NULL,
    device_id text NOT NULL,
    contact_type text NOT NULL CHECK (contact_type IN ('device_metadata','subscription_status','club_health')),
    client_version text CHECK (client_version IS NULL OR length(client_version) <= 32),
    http_status integer NOT NULL CHECK (http_status BETWEEN 100 AND 599),
    duration_ms integer NOT NULL CHECK (duration_ms >= 0),
    service_started_at timestamptz,
    initial_api_failure text CHECK (initial_api_failure IN ('dns','tcp','tls','timeout','refused','5xx','auth','unsupported','unknown')),
    initial_api_failure_at timestamptz,
    CHECK ((initial_api_failure IS NULL) = (initial_api_failure_at IS NULL))
);
CREATE INDEX IF NOT EXISTS client_contact_history_age ON client_contact_history(observed_at, id);
CREATE INDEX IF NOT EXISTS client_contact_history_device ON client_contact_history(device_id, observed_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS client_contact_history_failure ON client_contact_history(device_id, initial_api_failure_at) WHERE initial_api_failure_at IS NOT NULL;
INSERT INTO schema_migrations(version) VALUES(16) ON CONFLICT DO NOTHING;
