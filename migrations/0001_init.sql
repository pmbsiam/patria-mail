CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,email TEXT NOT NULL UNIQUE COLLATE NOCASE,password_hash TEXT NOT NULL,password_salt TEXT NOT NULL,created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,token_hash TEXT NOT NULL UNIQUE,expires_at INTEGER NOT NULL,created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS sessions_token_idx ON sessions(token_hash);
CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY,owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,folder TEXT NOT NULL CHECK(folder IN ('inbox','sent','drafts','trash','spam')),sender TEXT NOT NULL,recipient TEXT NOT NULL,subject TEXT NOT NULL,preview TEXT NOT NULL DEFAULT '',object_key TEXT NOT NULL,received_at INTEGER NOT NULL,is_read INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS messages_owner_folder_time ON messages(owner_id,folder,received_at DESC);
