-- 로그인 방식을 해제한 뒤 하루 동안은 새 방식을 연결할 수 없게 하는 시각.
-- (잠깐 빌린 세션으로 남의 로그인을 떼고 자기 것을 바로 붙여 바꿔치기하는 것을 막습니다.)
ALTER TABLE users ADD COLUMN relink_after INTEGER NOT NULL DEFAULT 0;
