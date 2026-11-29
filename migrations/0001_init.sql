-- wonnyoi.com 첫 스키마. 시각은 모두 초 단위(UTC)입니다.
-- 모든 ID는 128비트 난수(22자)이고, 순번을 쓰지 않습니다.

CREATE TABLE users (
  id TEXT PRIMARY KEY,
  nickname TEXT NOT NULL CHECK (length(nickname) BETWEEN 1 AND 20),
  created_at INTEGER NOT NULL
) STRICT;

-- 로그인 방식. 한 사용자가 여러 개를 연결할 수 있습니다.
CREATE TABLE identities (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider TEXT NOT NULL CHECK (provider IN ('kakao', 'google')),
  provider_uid TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (provider, provider_uid)
) STRICT;
CREATE INDEX identities_user ON identities(user_id);

-- 쿠키 값의 해시만 저장합니다.
CREATE TABLE sessions (
  id_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX sessions_user ON sessions(user_id);
CREATE INDEX sessions_expires ON sessions(expires_at);

-- 로그인 진행 중 상태. 10분 뒤 만료되고 한 번 쓰면 지워집니다.
CREATE TABLE oauth_states (
  state_hash TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  code_verifier TEXT NOT NULL,
  nonce TEXT NOT NULL,
  next_path TEXT NOT NULL,
  link_user_id TEXT,
  expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX oauth_states_expires ON oauth_states(expires_at);

CREATE TABLE guestbook (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 300),
  created_at INTEGER NOT NULL,
  updated_at INTEGER,
  hidden_at INTEGER
) STRICT;
CREATE INDEX guestbook_list ON guestbook(created_at DESC, id DESC);
CREATE INDEX guestbook_user ON guestbook(user_id);

-- 편지 본문은 AES-256-GCM 암호문(base64url)으로만 저장합니다.
CREATE TABLE letters (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 60),
  body_enc TEXT NOT NULL,
  iv TEXT NOT NULL,
  key_version INTEGER NOT NULL,
  open_at INTEGER,
  created_at INTEGER NOT NULL,
  read_at INTEGER
) STRICT;
CREATE INDEX letters_user ON letters(user_id, created_at DESC);
CREATE INDEX letters_created ON letters(created_at DESC);

CREATE TABLE rate_limits (
  key TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (key, window_start)
) STRICT;
CREATE INDEX rate_limits_expires ON rate_limits(expires_at);

-- 보안 기록. IP는 해시로만 남기고 90일 뒤 지웁니다.
CREATE TABLE security_events (
  id TEXT PRIMARY KEY,
  at INTEGER NOT NULL,
  type TEXT NOT NULL,
  user_id TEXT,
  ip_hash TEXT,
  detail TEXT
) STRICT;
CREATE INDEX security_events_at ON security_events(at);
