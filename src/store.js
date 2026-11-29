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

// CSRF 토큰은 세션 값에서 서버 비밀값으로 계산합니다. 따로 저장하지 않습니다.
export const csrfFor = (env, token) => hmac(String(env.SESSION_SECRET), `csrf:${token}`);

export const sessionCookie = (env, token) => buildCookie(env, cookieConfig(env).sid, token, SESSION_TTL);
export const clearSessionCookie = (env) => buildCookie(env, cookieConfig(env).sid, '', 0);

/* ---------- 요청 횟수 제한 ---------- */

// 정해진 시간 칸마다 횟수를 셉니다. 넘은 요청도 계속 세어서, 반복 시도가 스스로 풀리지 않게 합니다.
async function hit(env, key, limit, windowSeconds) {
  const start = Math.floor(now() / windowSeconds) * windowSeconds;
  const row = await env.DB.prepare(
    'INSERT INTO rate_limits (key, window_start, count, expires_at) VALUES (?1, ?2, 1, ?3) ' +
      'ON CONFLICT (key, window_start) DO UPDATE SET count = count + 1 RETURNING count',
  )
    .bind(key, start, start + windowSeconds * 2)
    .first();
  return Number(row?.count ?? 1) <= limit;
}

// rules: [{ key, limit, window }]. 하나라도 넘으면 429로 거부하고 기록을 남깁니다.
export async function enforceLimits(env, ctx, rules, eventFields = {}) {
  let allowed = true;
  for (const rule of rules) {
    if (!(await hit(env, `${rule.key}:${rule.window}`, rule.limit, rule.window))) allowed = false;
  }
  if (!allowed) {
    logEvent(env, ctx, 'rate_limited', { ...eventFields, detail: rules[0]?.key.split(':')[0] });
    throw rateLimited();
  }
}

/* ---------- 보안 기록 ---------- */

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
  ctx.waitUntil(
    env.DB.prepare('INSERT INTO security_events (id, at, type, user_id, ip_hash, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6)')
      .bind(newId(), record.at, record.type, record.userId, record.ip, record.detail)
      .run()
      .catch(() => {}),
  );
}

/* ---------- 정리 (하루 한 번) ---------- */

export async function cleanup(env) {
  const current = now();
  await env.DB.batch([
    env.DB.prepare('DELETE FROM sessions WHERE expires_at <= ?1').bind(current),
    env.DB.prepare('DELETE FROM oauth_states WHERE expires_at <= ?1').bind(current),
    env.DB.prepare('DELETE FROM rate_limits WHERE expires_at <= ?1').bind(current),
    env.DB.prepare('DELETE FROM security_events WHERE at <= ?1').bind(current - 90 * 86400),
  ]);
}
