-- 레드팀(모의 공격) 결과를 반영한 변경.

-- 1) 로그인 진행 상태는 더 이상 DB에 두지 않습니다(암호화한 쿠키에 담습니다).
--    로그인하지 않은 요청이 DB에 쓰는 일을 없애기 위해서입니다. 한 번 쓴 state만 기록해 재사용을 막습니다.
DROP INDEX IF EXISTS oauth_states_expires;
DROP TABLE IF EXISTS oauth_states;
CREATE TABLE oauth_used (
  state_hash TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

-- 2) 횟수 제한 표는 가장 자주 쓰는 표라서, 한 번 쓸 때 드는 행 수를 줄입니다(색인 없는 한 덩어리 표).
DROP INDEX IF EXISTS rate_limits_expires;
DROP TABLE IF EXISTS rate_limits;
CREATE TABLE rate_limits (
  key TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (key, window_start)
) STRICT, WITHOUT ROWID;

-- 세션은 계정당 5개까지만 두므로 만료 색인이 필요 없습니다.
DROP INDEX IF EXISTS sessions_expires;

-- 3) 한 계정에 같은 서비스의 로그인은 하나만 연결할 수 있습니다(동시에 두 번 눌러도 DB가 막습니다).
DROP INDEX IF EXISTS identities_user;
CREATE UNIQUE INDEX identities_user_provider ON identities(user_id, provider);

-- 4) 계정마다 고정된 짧은 표식(같은 닉네임을 쓰는 다른 사람과 구분)과 사이트 주인 표시.
ALTER TABLE users ADD COLUMN mark TEXT NOT NULL DEFAULT '';
UPDATE users SET mark = lower(hex(randomblob(3))) WHERE mark = '';
ALTER TABLE users ADD COLUMN is_owner INTEGER NOT NULL DEFAULT 0;

-- 5) 편지에는 보낸 시점의 닉네임을 함께 남깁니다(나중에 닉네임을 바꿔도 받은 편지의 이름은 그대로).
ALTER TABLE letters ADD COLUMN sender_name TEXT;
UPDATE letters SET sender_name = (SELECT nickname FROM users WHERE users.id = letters.user_id) WHERE sender_name IS NULL;
