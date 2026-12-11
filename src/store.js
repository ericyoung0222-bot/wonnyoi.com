// DB를 쓰는 공통 기능: 세션, 요청 횟수 제한, 보안 기록, 오래된 행 정리.
// 모든 쿼리는 prepare().bind()만 씁니다. 값을 SQL 글자에 직접 이어 붙이지 않습니다.
import { rateLimited } from './errors.js';
import { buildCookie, cookieConfig, hmac, newId, now, randomToken, readCookie, sha256Hex } from './util.js';

export const SESSION_TTL = 30 * 86400;
// 한 계정이 동시에 유지하는 세션 수. 넘으면 오래된 것부터 지웁니다(로그인을 반복해 표를 키우는 것 방지).
const SESSIONS_PER_USER = 5;

/* ---------- 세션 ---------- */

// 쿠키에는 256비트 난수를 주고, DB에는 그 해시만 저장합니다(DB가 유출돼도 세션을 훔칠 수 없음).
// 세션은 그 로그인 방식이 이 계정에 아직 연결돼 있을 때만 만들어집니다(같은 문장 안에서 확인).
// 로그인이 끝나는 순간에 계정 주인이 그 방식을 해제했다면 세션이 생기지 않고 null을 돌려줍니다.
export async function createSession(env, userId, provider, providerUid) {
  const token = randomToken(32);
  const hash = await sha256Hex(token);
  const created = now();
  const [inserted] = await env.DB.batch([
    env.DB.prepare(
      'INSERT INTO sessions (id_hash, user_id, created_at, expires_at) SELECT ?1, ?2, ?3, ?4 ' +
        'WHERE EXISTS (SELECT 1 FROM identities WHERE user_id = ?2 AND provider = ?5 AND provider_uid = ?6)',
    ).bind(hash, userId, created, created + SESSION_TTL, provider, providerUid),
    env.DB.prepare(
      'DELETE FROM sessions WHERE user_id = ?1 AND id_hash != ?2 AND id_hash NOT IN ' +
        '(SELECT id_hash FROM sessions WHERE user_id = ?1 AND id_hash != ?2 ORDER BY created_at DESC LIMIT ?3)',
    ).bind(userId, hash, SESSIONS_PER_USER - 1),
  ]);
  return Number(inserted?.meta?.changes ?? 0) === 1 ? token : null;
}

export async function getSession(env, request) {
  const token = readCookie(request, cookieConfig(env).sid);
  if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
  const row = await env.DB.prepare(
    'SELECT s.user_id AS userId, s.created_at AS createdAt, u.nickname AS nickname, u.is_owner AS isOwner, u.relink_after AS relinkAfter ' +
      'FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id_hash = ?1 AND s.expires_at > ?2',
  )
    .bind(await sha256Hex(token), now())
    .first();
  if (!row) return null;
  return { token, userId: row.userId, nickname: row.nickname, createdAt: Number(row.createdAt), isOwner: row.isOwner === 1, relinkAfter: Number(row.relinkAfter) };
}

export async function destroySession(env, token) {
  await env.DB.prepare('DELETE FROM sessions WHERE id_hash = ?1').bind(await sha256Hex(token)).run();
}

// 로그아웃하면 이 사용자의 모든 기기 세션을 함께 끊습니다.
export async function destroyAllSessions(env, userId) {
  await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?1').bind(userId).run();
}

// 계정 하나를 통째로 지우는 문장 묶음(편지·글·세션·로그인 방식·계정). batch로 한 번에 실행합니다.
// 본인이 계정 화면에서 지울 때와, 카카오가 "연결을 끊었다"고 알려 올 때 함께 씁니다.
// claimed를 주면, 한 번 쓴 값 표(oauth_used)에 그 표식이 있을 때만 각 문장이 실행됩니다.
// (카카오 알림 처리에서 "지워도 되는지"를 같은 묶음 안에서 확인하는 데 씁니다.)
export const accountDeletion = (env, userId, claimed = null) =>
  claimed === null
    ? [
        env.DB.prepare('DELETE FROM letters WHERE user_id = ?1').bind(userId),
        env.DB.prepare('DELETE FROM guestbook WHERE user_id = ?1').bind(userId),
        env.DB.prepare('DELETE FROM sessions WHERE user_id = ?1').bind(userId),
        env.DB.prepare('DELETE FROM identities WHERE user_id = ?1').bind(userId),
        env.DB.prepare('DELETE FROM users WHERE id = ?1').bind(userId),
      ]
    : [
        env.DB.prepare('DELETE FROM letters WHERE user_id = ?1 AND EXISTS (SELECT 1 FROM oauth_used WHERE state_hash = ?2)').bind(userId, claimed),
        env.DB.prepare('DELETE FROM guestbook WHERE user_id = ?1 AND EXISTS (SELECT 1 FROM oauth_used WHERE state_hash = ?2)').bind(userId, claimed),
        env.DB.prepare('DELETE FROM sessions WHERE user_id = ?1 AND EXISTS (SELECT 1 FROM oauth_used WHERE state_hash = ?2)').bind(userId, claimed),
        env.DB.prepare('DELETE FROM identities WHERE user_id = ?1 AND EXISTS (SELECT 1 FROM oauth_used WHERE state_hash = ?2)').bind(userId, claimed),
        env.DB.prepare('DELETE FROM users WHERE id = ?1 AND EXISTS (SELECT 1 FROM oauth_used WHERE state_hash = ?2)').bind(userId, claimed),
      ];

// CSRF 토큰은 세션 값에서 서버 비밀값으로 계산합니다. 따로 저장하지 않습니다.
export const csrfFor = (env, token) => hmac(String(env.SESSION_SECRET), `csrf:${token}`);

export const sessionCookie = (env, token) => buildCookie(env, cookieConfig(env).sid, token, SESSION_TTL);
export const clearSessionCookie = (env) => buildCookie(env, cookieConfig(env).sid, '', 0);

/* ---------- 요청 횟수 제한 ---------- */

// Worker 인스턴스의 메모리에 두는 횟수표. 키마다 시간 칸 하나를 기억합니다.
// 인스턴스가 바뀌면 비워지므로 "대략 맞는" 제한이고, 정확한 제한은 DB(rate_limits)가 맡습니다.
// 횟수표는 둘로 나눕니다. 접속 주소로 만든 키(누구나 주소를 바꿔 가며 수없이 만들 수 있음)와
// 계정·로그인으로 만든 키(로그인했거나 로그인 서비스가 확인해 준 요청만 만들 수 있음)를 섞어 두면,
// 주소를 바꿔 가며 표를 가득 채워 계정 쪽 제한까지 지워 버릴 수 있기 때문입니다.
const addressCounters = new Map();
const accountCounters = new Map();
const MAX_COUNTERS = 20000;

function counterFor(table, name, windowSeconds) {
  const current = now();
  const start = Math.floor(current / windowSeconds) * windowSeconds;
  let entry = table.get(name);
  if (!entry || entry.start !== start) {
    if (!entry && table.size >= MAX_COUNTERS) {
      for (const [key, value] of table) if (value.start + value.window <= current) table.delete(key);
      // 그래도 가득 차 있으면 전부 비우지 않고, 가장 먼저 만들어진 4분의 1만 버립니다.
      if (table.size >= MAX_COUNTERS) {
        let drop = MAX_COUNTERS / 4;
        for (const key of table.keys()) {
          table.delete(key);
          drop -= 1;
          if (drop <= 0) break;
        }
      }
    }
    entry = { start, window: windowSeconds, n: 0, blockedUntil: 0 };
    table.set(name, entry);
  }
  return entry;
}

// 메모리에서만 세는 제한. DB를 전혀 건드리지 않으므로 로그인하지 않은 요청에 씁니다.
// (로그인하지 않은 요청이 DB에 쓰게 두면, 요청을 퍼부어 D1 무료 요금제의 하루 쓰기 한도를 소진시킬 수 있습니다.)
// 시도한 횟수를 모두 셉니다. 하나라도 넘으면 false.
// byAccount: 키가 계정·로그인 기준이면 true(계정 쪽 표에 둡니다).
export function allowMemory(rules, { byAccount = false } = {}) {
  const table = byAccount ? accountCounters : addressCounters;
  const current = now();
  // 먼저 이미 넘은 규칙이 있는지 봅니다. 넘었으면 새 칸을 만들지 않고 거부합니다
  // (막힌 대역이 주소를 바꿔 가며 칸만 늘리는 것을 막습니다).
  for (const rule of rules) {
    const entry = table.get(`m:${rule.key}:${rule.window}`);
    if (entry && entry.start === Math.floor(current / rule.window) * rule.window && entry.n >= rule.limit) return false;
  }
  for (const rule of rules) counterFor(table, `m:${rule.key}:${rule.window}`, rule.window).n += 1;
  return true;
}

// allowMemory가 센 횟수를 한 번 돌려놓습니다(접속 주소 쪽 표만).
// 카카오 웹훅에서 씁니다: 서명을 확인하기 전에는 누구의 요청이든 세고, 카카오의 서명이 확인되면 돌려놓습니다.
// 그러지 않으면 카카오 서버 한 주소에서 진짜 알림이 몰릴 때 다른 사람의 알림이 한도에 걸려 버립니다.
export function refundMemory(rules) {
  const current = now();
  for (const rule of rules) {
    const entry = addressCounters.get(`m:${rule.key}:${rule.window}`);
    if (entry && entry.start === Math.floor(current / rule.window) * rule.window && entry.n > 0) entry.n -= 1;
  }
}

// DB로 세는 제한. rules: [{ key, limit, window }]. 하나라도 넘으면 429로 거부하고 기록을 남깁니다.
//  - 허용된 요청만 셉니다. 거부된 요청은 DB에 쓰지 않아서, 계속 눌러도 한도가 줄지 않고 쓰기 한도도 닳지 않습니다.
//  - 메모리에서 먼저 자리를 잡은 뒤 DB를 봅니다. 같은 순간에 수백 개가 몰려도 한도만큼만 DB까지 갑니다.
//  - 시간 칸의 경계에서 두 칸의 한도를 연달아 쓰지 못하게, 바로 앞 칸의 횟수를 남은 시간만큼 얹어 계산합니다.
export async function enforceLimits(env, ctx, rules, eventFields = {}) {
  const current = now();
  const items = rules.map((rule) => {
    const name = `${rule.key}:${rule.window}`;
    return { rule, name, entry: counterFor(accountCounters, name, rule.window), carried: 0 };
  });

  let allowed = true;
  const taken = [];
  for (const item of items) {
    if (item.entry.blockedUntil > current || item.entry.n >= item.rule.limit) {
      allowed = false;
      break;
    }
    item.entry.n += 1;
    taken.push(item);
  }

  if (allowed) {
    try {
      const seen = await env.DB.batch(
        items.map((item) =>
          env.DB.prepare('SELECT window_start AS start, count FROM rate_limits WHERE key = ?1 AND window_start IN (?2, ?3)').bind(item.name, item.entry.start, item.entry.start - item.rule.window),
        ),
      );
      items.forEach((item, index) => {
        let used = 0;
        let previous = 0;
        for (const row of seen[index].results ?? []) {
          if (Number(row.start) === item.entry.start) used = Number(row.count);
          else previous = Number(row.count);
        }
        item.carried = Math.min(previous, item.rule.limit) * (1 - (current - item.entry.start) / item.rule.window);
        if (used + item.carried + 1 > item.rule.limit) {
          allowed = false;
          // 한도에 찬 키는 잠깐 기억해, 같은 요청이 이어져도 DB를 다시 읽지 않습니다.
          item.entry.blockedUntil = current + Math.min(30, item.rule.window);
        }
      });
      if (allowed) {
        const added = await env.DB.batch(
          items.map((item) =>
            env.DB.prepare(
              'INSERT INTO rate_limits (key, window_start, count, expires_at) VALUES (?1, ?2, 1, ?3) ' +
                'ON CONFLICT (key, window_start) DO UPDATE SET count = count + 1 RETURNING count',
            ).bind(item.name, item.entry.start, item.entry.start + item.rule.window * 2),
          ),
        );
        items.forEach((item, index) => {
          // 다른 인스턴스와 같은 순간에 겹친 경우를 대비해 한 번 더 확인합니다.
          if (Number(added[index].results?.[0]?.count ?? 1) + item.carried > item.rule.limit) allowed = false;
        });
      }
    } catch (error) {
      for (const item of taken) item.entry.n -= 1;
      throw error;
    }
  }

  if (!allowed) {
    // 거부되면 잡아 둔 자리를 모두 돌려놓습니다(메모리에서 거부된 경우도 포함).
    // 돌려놓지 않으면, 뒤 규칙에 걸려 거부된 시도가 앞 규칙(예: 같은 주소의 가입 수)을 계속 깎습니다.
    for (const item of taken) item.entry.n -= 1;
    logEvent(env, ctx, 'rate_limited', { ...eventFields, detail: rules[0]?.key.split(':')[0] });
    throw rateLimited();
  }
}

/* ---------- 보안 기록 ---------- */

// DB에 남기는 기록은 종류별로 1분에 10건, 하루에 40건까지입니다(Worker 인스턴스당). 넘는 것은 로그에만 남깁니다.
// 거부되는 요청을 퍼부어도 DB 쓰기가 늘지 않게 하기 위해서입니다. 종류별로 따로 세므로,
// 한 종류를 일부러 채워도 다른 종류의 기록은 계속 남습니다.
const EVENTS_PER_MINUTE = 10;
const EVENTS_PER_DAY = 40;
// 드물고 중요한 일은 항상 DB에 남깁니다. 글쓰기를 긴급 차단한 동안에도 남깁니다.
// (이 일들은 로그인한 사용자의 DB 쓰기나 카카오가 서명한 알림과 함께만 일어나므로, 아무나 늘릴 수 없습니다.)
const ALWAYS_STORED = new Set(['account_deleted', 'identity_linked', 'identity_unlinked', 'owner_set']);
let eventMinute = 0;
let eventDay = 0;
const minuteCounts = new Map();
const dayCounts = new Map();

function mayStoreEvent(type) {
  if (ALWAYS_STORED.has(type)) return true;
  const current = now();
  const minute = Math.floor(current / 60);
  const day = Math.floor(current / 86400);
  if (minute !== eventMinute) {
    eventMinute = minute;
    minuteCounts.clear();
  }
  if (day !== eventDay) {
    eventDay = day;
    dayCounts.clear();
  }
  const perMinute = (minuteCounts.get(type) ?? 0) + 1;
  minuteCounts.set(type, perMinute);
  if (perMinute > EVENTS_PER_MINUTE) return false;
  const perDay = (dayCounts.get(type) ?? 0) + 1;
  dayCounts.set(type, perDay);
  return perDay <= EVENTS_PER_DAY;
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
  // 글쓰기를 긴급 차단한 동안에는 기록도 DB에 쓰지 않고 로그에만 남깁니다.
  // 예외: 계정 삭제, 로그인 방식 연결·해제, 주인 지정은 차단 중에도 실제로 일어나므로 DB에 남깁니다.
  if ((env.WRITES_ENABLED !== 'true' && !ALWAYS_STORED.has(type)) || !mayStoreEvent(type)) return;
  ctx.waitUntil(
    env.DB.prepare('INSERT INTO security_events (id, at, type, user_id, ip_hash, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6)')
      .bind(newId(), record.at, record.type, record.userId, record.ip, record.detail)
      .run()
      .catch(() => {}),
  );
}

// 로컬 테스트 전용: 메모리에 기억한 횟수표와 기록 횟수를 비웁니다.
export function resetMemoryForTests() {
  addressCounters.clear();
  accountCounters.clear();
  minuteCounts.clear();
  dayCounts.clear();
}

/* ---------- 정리 (한 시간에 한 번) ---------- */

// 한 번에 5,000행씩, 남은 것이 있으면 최대 5번까지 이어서 지웁니다(지우는 것도 D1 쓰기로 계산됩니다).
const PURGE_BATCH = 5000;
const PURGE_ROUNDS = 5;

async function purge(label, make) {
  try {
    for (let round = 0; round < PURGE_ROUNDS; round += 1) {
      const result = await make().run();
      if (Number(result.meta?.changes ?? 0) < PURGE_BATCH) break;
    }
  } catch (error) {
    // 한 표의 정리가 실패해도 다른 표는 계속 정리합니다.
    console.error(JSON.stringify({ cleanup_failed: label, message: String(error?.message ?? error).slice(0, 200) }));
  }
}

export async function cleanup(env) {
  const current = now();
  await purge('sessions', () =>
    env.DB.prepare('DELETE FROM sessions WHERE id_hash IN (SELECT id_hash FROM sessions WHERE expires_at <= ?1 LIMIT 5000)').bind(current),
  );
  await purge('oauth_used', () =>
    env.DB.prepare('DELETE FROM oauth_used WHERE state_hash IN (SELECT state_hash FROM oauth_used WHERE expires_at <= ?1 LIMIT 5000)').bind(current),
  );
  await purge('rate_limits', () =>
    env.DB.prepare('DELETE FROM rate_limits WHERE (key, window_start) IN (SELECT key, window_start FROM rate_limits WHERE expires_at <= ?1 LIMIT 5000)').bind(current),
  );
  await purge('security_events', () =>
    env.DB.prepare('DELETE FROM security_events WHERE id IN (SELECT id FROM security_events WHERE at <= ?1 LIMIT 5000)').bind(current - 90 * 86400),
  );
}
