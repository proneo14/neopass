-- Databases created by the desktop app before v1.0.9 got a 001_initial.sql without these tables.

CREATE TABLE IF NOT EXISTS passkey_credentials (
    id                    TEXT PRIMARY KEY,
    user_id               TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id         BLOB NOT NULL UNIQUE,
    rp_id                 TEXT NOT NULL,
    rp_name               TEXT,
    user_handle           BLOB NOT NULL,
    username              TEXT,
    display_name          TEXT,
    public_key_cbor       BLOB NOT NULL,
    encrypted_private_key BLOB NOT NULL,
    private_key_nonce     BLOB NOT NULL,
    sign_count            INTEGER NOT NULL DEFAULT 0,
    aaguid                BLOB,
    transports            TEXT,
    discoverable          INTEGER NOT NULL DEFAULT 1,
    backed_up             INTEGER NOT NULL DEFAULT 0,
    algorithm             INTEGER NOT NULL DEFAULT -7,
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    last_used_at          TEXT
);

CREATE TABLE IF NOT EXISTS hardware_auth_keys (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id   BLOB NOT NULL UNIQUE,
    public_key_cbor BLOB NOT NULL,
    sign_count      INTEGER NOT NULL DEFAULT 0,
    aaguid          BLOB,
    transports      TEXT,
    name            TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    last_used_at    TEXT
);

CREATE INDEX IF NOT EXISTS idx_passkey_cred_rp_user      ON passkey_credentials (rp_id, user_id);
CREATE INDEX IF NOT EXISTS idx_passkey_cred_cred_id      ON passkey_credentials (credential_id);
CREATE INDEX IF NOT EXISTS idx_hw_auth_keys_user         ON hardware_auth_keys (user_id);
CREATE INDEX IF NOT EXISTS idx_hw_auth_keys_cred_id      ON hardware_auth_keys (credential_id);
