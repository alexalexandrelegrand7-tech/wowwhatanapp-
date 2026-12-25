CREATE TABLE IF NOT EXISTS users(
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  username TEXT UNIQUE,
  first_name TEXT,
  last_name TEXT,
  bio TEXT,
  avatar_url TEXT,
  public_key TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_codes(
  email TEXT PRIMARY KEY,
  code TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS conversations(
  id TEXT PRIMARY KEY,
  type TEXT DEFAULT 'direct',
  name TEXT,
  owner_id TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS conversation_members(
  conversation_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  pinned INTEGER DEFAULT 0,
  favorite INTEGER DEFAULT 0,
  archived INTEGER DEFAULT 0,
  blocked INTEGER DEFAULT 0,
  muted INTEGER DEFAULT 0,
  hidden INTEGER DEFAULT 0,
  wallpaper TEXT,
  last_read_at INTEGER DEFAULT 0,
  joined_at INTEGER NOT NULL,
  PRIMARY KEY(conversation_id, user_id)
);

CREATE TABLE IF NOT EXISTS messages(
  id TEXT PRIMARY KEY,
  conversation_id TEXT NOT NULL,
  sender_id TEXT NOT NULL,
  type TEXT DEFAULT 'text',
  content TEXT,
  media_url TEXT,
  media_name TEXT,
  media_size INTEGER,
  reply_to TEXT,
  ephemeral_seconds INTEGER,
  expires_at INTEGER,
  edited_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_msgs ON messages(conversation_id, created_at DESC);

CREATE TABLE IF NOT EXISTS reactions(
  message_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  emoji TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(message_id, user_id)
);

CREATE TABLE IF NOT EXISTS message_deletes(
  message_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  deleted_for_all INTEGER DEFAULT 0,
  PRIMARY KEY(message_id, user_id)
);

CREATE TABLE IF NOT EXISTS backups(
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  r2_key TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  size INTEGER
);

CREATE TABLE IF NOT EXISTS statuses(
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  type TEXT DEFAULT 'text',
  content TEXT,
  media_url TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS channels(
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS channel_members(
  channel_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  role TEXT DEFAULT 'member',
  joined_at INTEGER NOT NULL,
  PRIMARY KEY(channel_id, user_id)
);

CREATE TABLE IF NOT EXISTS channel_messages(
  id TEXT PRIMARY KEY,
  channel_id TEXT NOT NULL,
  sender_id TEXT NOT NULL,
  content TEXT,
  created_at INTEGER NOT NULL
);
