-- 로그인 방식마다 "이 방식으로 마지막으로 본인 확인을 마친 시각"을 남깁니다.
-- 카카오가 보내는 "연결 해제" 알림이 늦게 오거나 다시 올 수 있습니다. 그 알림이 가리키는 일보다
-- 나중에 같은 로그인으로 다시 들어온 사람은 이미 카카오와 다시 연결한 것이므로, 계정을 지우지 않습니다.
ALTER TABLE identities ADD COLUMN seen_at INTEGER NOT NULL DEFAULT 0;
UPDATE identities SET seen_at = created_at WHERE seen_at = 0;
