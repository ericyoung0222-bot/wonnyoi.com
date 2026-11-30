// DB를 쓰는 공통 기능: 세션, 요청 횟수 제한, 보안 기록, 오래된 행 정리.
// 모든 쿼리는 prepare().bind()만 씁니다. 값을 SQL 글자에 직접 이어 붙이지 않습니다.
import { rateLimited } from './errors.js';
import { buildCookie, cookieConfig, hmac, newId, now, randomToken, readCookie, sha256Hex } from './util.js';

export const SESSION_TTL = 30 * 86400;

/* ---------- 세션 ---------- */

// 쿠키에는 256비트 난수를 주고, DB에는 그 해시만 저장합니다(DB가 유출돼도 세션을 훔칠 수 없음).
export async function createSession(env, userId) {
  const token = randomToken(32);
  const created = now();
  await env.DB.prepare('INSERT INTO sessions (id_hash, user_id, created_at, expires_at) VALUES (?1, ?2, ?3, ?4)')
    .bind(await sha256Hex(token), userId, created, created + SESSION_TTL)
    .run();
  return token;
}

export async function getSession(env, request) {
  const token = readCookie(request, cookieConfig(env).sid);
  if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
  const row = await env.DB.prepare(
    'SELECT s.user_id AS userId, u.nickname AS nickname FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id_hash = ?1 AND s.expires_at > ?2',
  )
    .bind(await sha256Hex(token), now())
    .first();
  return row ? { token, userId: row.userId, nickname: row.nickname } : null;
}

export async function destroySession(env, token) {
  await env.DB.prepare('DELETE FROM sessions WHERE id_hash = ?1').bind(await sha256Hex(token)).run();
}

// 로그아웃하면 이 사용자의 모든 기기 세션을 함께 끊습니다.
export async function destroyAllSessions(env, userId) {
  await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?1').bind(userId).run();
}

// CSRF 토큰은 세션 값에서 서버 비밀값으로 계산합니다. 따로 저장하지 않습니다.
export const csrfFor = (env, token) => hmac(String(env.SESSION_SECRET), `csrf:${token}`);

export const sessionCookie = (env, token) => buildCookie(env, cookieConfig(env).sid, token, SESSION_TTL);
export const clearSessionCookie = (env) => buildCookie(env, cookieConfig(env).sid, '', 0);

/* ---------- 요청 횟수 제한 ---------- */

// 한도를 넘긴 키는 그 시간 칸이 끝날 때까지 메모리에 기억합니다.
// 같은 요청이 계속 와도 DB에 쓰지 않고 거부해서, 요청을 퍼부어 D1 쓰기 한도를 소진시키는 공격을 막습니다.
const denied = new Map();
const MAX_DENIED = 5000;

function isDenied(name) {
  const until = denied.get(name);
  if (until === undefined) return false;
  if (until <= now()) {
    denied.delete(name);
    return false;
  }
  return true;
}

function rememberDenied(name, until) {
  if (denied.size >= MAX_DENIED) denied.clear();
  denied.set(name, until);
}

// 정해진 시간 칸마다 횟수를 셉니다.
async function hit(env, name, limit, windowSeconds) {
  const start = Math.floor(now() / windowSeconds) * windowSeconds;
  const row = await env.DB.prepare(
    'INSERT INTO rate_limits (key, window_start, count, expires_at) VALUES (?1, ?2, 1, ?3) ' +
      'ON CONFLICT (key, window_start) DO UPDATE SET count = count + 1 RETURNING count',
  )
    .bind(name, start, start + windowSeconds * 2)
    .first();
  return { ok: Number(row?.count ?? 1) <= limit, until: start + windowSeconds };
}

// rules: [{ key, limit, window }]. 하나라도 넘으면 429로 거부하고 기록을 남깁니다.
export async function enforceLimits(env, ctx, rules, eventFields = {}) {
  let allowed = true;
  for (const rule of rules) {
    const name = `${rule.key}:${rule.window}`;
    if (isDenied(name)) {
      allowed = false;
      continue;
    }
    const result = await hit(env, name, rule.limit, rule.window);
    if (!result.ok) {
      allowed = false;
      rememberDenied(name, result.until);
    }
  }
  if (!allowed) {
    logEvent(env, ctx, 'rate_limited', { ...eventFields, detail: rules[0]?.key.split(':')[0] });
    throw rateLimited();
  }
}

/* ---------- 보안 기록 ---------- */

// DB에 남기는 기록은 종류별로 1분에 10건까지입니다(Worker 인스턴스당). 넘는 것은 로그에만 남깁니다.
// 거부되는 요청을 퍼부어도 DB 쓰기가 늘지 않게 하기 위해서입니다.
const EVENTS_PER_MINUTE = 10;
let eventMinute = 0;
const eventCounts = new Map();

function mayStoreEvent(type) {
  const minute = Math.floor(now() / 60);
  if (minute !== eventMinute) {
    eventMinute = minute;
    eventCounts.clear();
  }
  const count = (eventCounts.get(type) ?? 0) + 1;
  eventCounts.set(type, count);
  return count <= EVENTS_PER_MINUTE;
}

// detail에는 짧은 코드만 넣습니다. 비밀번호·토큰·본문·IP 원문은 절대 넣지 않습니다.
export function logEvent(env, ctx, type, fields = {}) {
  const record = {
    at: now(),
    type,
    userId: fields.userId ?? null,
    ip: fields.ip ?? null,
    detail: typeof fields.detail === 'string' ? fields.detail.slice(0, 60) : null,
  };
  console.log(JSON.stringify({ security_event: record }));
  if (!mayStoreEvent(type)) return;
  ctx.waitUntil(
    env.DB.prepare('INSERT INTO security_events (id, at, type, user_id, ip_hash, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6)')
      .bind(newId(), record.at, record.type, record.userId, record.ip, record.detail)
      .run()
      .catch(() => {}),
  );
}

// 로컬 테스트 전용: 메모리에 기억한 거부 목록과 기록 횟수를 비웁니다.
export function resetMemoryForTests() {
  denied.clear();
  eventCounts.clear();
}

/* ---------- 정리 (하루 한 번) ---------- */

// 한 번에 지우는 양에 상한을 둡니다(지우는 것도 D1 쓰기로 계산됩니다). 남은 것은 다음 날 지웁니다.
export async function cleanup(env) {
  const current = now();
  await env.DB.batch([
    env.DB.prepare('DELETE FROM sessions WHERE rowid IN (SELECT rowid FROM sessions WHERE expires_at <= ?1 LIMIT 2000)').bind(current),
    env.DB.prepare('DELETE FROM oauth_states WHERE rowid IN (SELECT rowid FROM oauth_states WHERE expires_at <= ?1 LIMIT 5000)').bind(current),
    env.DB.prepare('DELETE FROM rate_limits WHERE rowid IN (SELECT rowid FROM rate_limits WHERE expires_at <= ?1 LIMIT 5000)').bind(current),
    env.DB.prepare('DELETE FROM security_events WHERE rowid IN (SELECT rowid FROM security_events WHERE at <= ?1 LIMIT 5000)').bind(current - 90 * 86400),
  ]);
}
