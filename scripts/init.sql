CREATE TABLE IF NOT EXISTS entry (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    subject             TEXT    NOT NULL,
    text                TEXT    NOT NULL,
    timestamp_formatted TEXT    NOT NULL,
    timestamp           INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS session (
    token       TEXT    PRIMARY KEY,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS config (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
