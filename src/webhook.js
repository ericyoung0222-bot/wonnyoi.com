// 카카오 "계정 상태 변경 웹훅" 받기.
// 사용자가 카카오 쪽(카카오계정의 "연결된 서비스 관리" 등)에서 이 사이트와의 연결을 끊거나 카카오계정을 지우면,
// 카카오가 그 사실을 서명한 토큰(SET, RS256 JWT)에 담아 이 주소로 보냅니다. 받으면 그 사람의 정보를 지웁니다.
//
// 이 주소는 로그인 없이 누구나 부를 수 있습니다. 그래서 카카오의 서명이 확인되기 전에는 DB를 읽지도 쓰지도 않습니다.
// 어드민 키를 쓰는 예전 방식("연결 해제 웹훅")을 쓰지 않는 이유: 앱 전체를 조작할 수 있는 어드민 키를
// 서버에 두지 않아도 되고, 카카오의 공개키만으로 진짜인지 확인할 수 있기 때문입니다.
import { HttpError, forbidden, notFound, rateLimited, unsupported } from './errors.js';
import { accountDeletion, allowMemory, logEvent, refundMemory } from './store.js';
import { fromB64url, hmac, json, now, readBytes, securityHeaders } from './util.js';

const ISSUER = 'https://kauth.kakao.com';
const JWKS_URL = `${ISSUER}/.well-known/jwks.json`;
const USER_UNLINKED = 'https://schemas.openid.net/secevent/oauth/event-type/user-unlinked';
// 카카오가 보내는 토큰은 1KB 안팎입니다.
const MAX_SET_BYTES = 8 * 1024;
// 발급된 지 하루가 넘은 토큰은 받지 않습니다(카카오의 재전송은 2시간 남짓 안에 끝납니다).
const MAX_AGE = 86400;
const CLOCK_SKEW = 300;
// 이벤트보다 이만큼 넘게 뒤에 본인 확인을 마친 로그인은 "그 뒤에 다시 연결한 것"으로 보고 건드리지 않습니다.
// 0으로 두지 않는 이유: 카카오의 시계가 이 서버보다 몇 초 느리면 진짜 해제 알림을 놓칠 수 있기 때문입니다.
const ORDER_MARGIN = 5;
// 공개키는 한 시간 동안은 다시 받지 않고 씁니다.
const KEY_TTL = 3600;
// 한 시간이 지났는데 새로 받지 못하면, 받은 지 하루가 안 된 목록은 그대로 씁니다(카카오 키 주소의 장애 대비).
const KEY_STALE_MAX = 86400;
// 다른 요청이 공개키를 받아 오는 중이면 이만큼까지 기다립니다(카카오는 3초 안에 응답을 받아야 합니다).
const KEY_WAIT_MS = 2000;
// 받은 지 하루가 안 된 목록에 그 키가 이미 있으면, 새 목록은 이만큼만 기다리고 가지고 있던 키로 확인합니다.
// (카카오 키 주소가 응답 없이 붙잡고 있을 때 3초를 거의 다 쓰지 않기 위해서입니다. 새 목록은 뒤에서 마저 받습니다.)
const KEY_HAVE_WAIT_MS = 800;

const decoder = new TextDecoder();
const encoder = new TextEncoder();
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/* ---------- 카카오 공개키 ---------- */

// 다시 받는 것은 성공 뒤 1분, 실패 뒤 30초에 한 번까지만 합니다.
// (가짜 토큰을 퍼부어 카카오로 나가는 요청을 늘리지 못하게 하기 위해서입니다.)
// busyUntil: 어떤 요청이 받아 오는 중이면 그 요청이 끝날 것으로 보는 시각(끝나면 0).
let keyCache = { at: 0, keys: [], nextTry: 0, busyUntil: 0 };

// 로컬 테스트 전용: 기억해 둔 공개키를 비웁니다.
export function resetWebhookKeysForTests() {
  keyCache = { at: 0, keys: [], nextTry: 0, busyUntil: 0 };
}

function jwksUrl(env) {
  const dev = !String(env.APP_ORIGIN).startsWith('https://');
  // 주소 바꿔치기는 로컬 개발에서만 허용합니다.
  return dev && env.KAKAO_JWKS_URL ? String(env.KAKAO_JWKS_URL) : JWKS_URL;
}

// 공개키 목록을 새로 받아 기억합니다. 실패해도 예외를 던지지 않습니다(가지고 있던 목록을 그대로 둡니다).
async function refreshKeys(env, current) {
  try {
    // 카카오는 3초 안에 응답을 받아야 하므로 오래 기다리지 않습니다.
    const response = await fetch(jwksUrl(env), { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(2500) });
    const data = response.ok ? await response.json() : null;
    const keys = Array.isArray(data?.keys) ? data.keys.filter((key) => key && typeof key === 'object').slice(0, 20) : [];
    if (keys.length > 0) keyCache = { at: now(), keys, nextTry: current + 60, busyUntil: 0 };
  } catch {
    // 받지 못했으면 가지고 있던 목록으로 확인합니다.
  } finally {
    keyCache.busyUntil = 0;
  }
}

// 그 키 번호(kid)의 공개키를 돌려줍니다. 없으면 null이고, 그때는 "가짜"가 아니라 "지금은 확인할 수 없음"으로 답합니다.
// 카카오가 키를 막 바꿨거나 키 주소가 잠깐 죽은 것일 수 있기 때문입니다(카카오가 나중에 다시 보냅니다).
async function findKey(env, ctx, kid) {
  const pick = () =>
    keyCache.keys.find((key) => key.kid === kid && key.kty === 'RSA' && (key.use === undefined || key.use === 'sig') && (key.alg === undefined || key.alg === 'RS256')) ?? null;
  // 받은 지 하루가 안 된 목록에 있는 키(한 시간이 넘었으면 새 목록을 먼저 받아 보려고 합니다).
  const usable = () => (keyCache.keys.length > 0 && now() - keyCache.at < KEY_STALE_MAX ? pick() : null);

  const current = now();
  if (keyCache.keys.length > 0 && current - keyCache.at < KEY_TTL) {
    const jwk = pick();
    if (jwk) return jwk;
  }
  const have = usable() !== null;
  if (current >= keyCache.nextTry) {
    keyCache.nextTry = current + 30;
    keyCache.busyUntil = current + 3;
    // 받아 오는 일은 이 요청의 연결과 따로 끝까지 가게 합니다(waitUntil).
    // 그러지 않으면 누군가 요청을 보내자마자 끊는 것만으로 "다음 시도는 30초 뒤"만 남기고 받아 오기를 죽일 수 있습니다.
    const refresh = refreshKeys(env, current);
    ctx.waitUntil(refresh);
    await (have ? Promise.race([refresh, sleep(KEY_HAVE_WAIT_MS)]) : refresh);
  } else {
    // 다른 요청이 받아 오는 중이면 끝날 때까지 잠깐 기다립니다.
    const limit = have ? KEY_HAVE_WAIT_MS : KEY_WAIT_MS;
    const started = Date.now();
    while (Date.now() - started < limit && now() <= keyCache.busyUntil) await sleep(100);
  }
  return usable();
}

/* ---------- 토큰 읽기 ---------- */

function parsePart(text) {
  try {
    const value = JSON.parse(decoder.decode(fromB64url(text)));
    return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
  } catch {
    return null;
  }
}

async function verifySignature(jwk, parts) {
  try {
    const key = await crypto.subtle.importKey(
      'jwk',
      { kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RS256', ext: true },
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify'],
    );
    return await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, fromB64url(parts[2]), encoder.encode(`${parts[0]}.${parts[1]}`));
  } catch {
    return false;
  }
}

// 카카오 회원번호: 로그인할 때 저장하는 것과 같은 모양(숫자 글자)만 받습니다.
function readUid(value) {
  const text = typeof value === 'number' && Number.isSafeInteger(value) ? String(value) : value;
  return typeof text === 'string' && /^[1-9]\d{0,19}$/.test(text) ? text : null;
}

// 이벤트가 가리키는 사용자. 토큰 전체의 대상(sub)과 이벤트의 대상이 다르면 처리하지 않습니다.
function subjectUid(payload, detail) {
  const top = payload.sub === undefined ? null : readUid(payload.sub);
  const subject = detail && typeof detail === 'object' ? detail.subject : undefined;
  if (subject === undefined) return top;
  if (!subject || typeof subject !== 'object' || subject.subject_type !== 'iss-sub') return null;
  if (typeof subject.iss !== 'string' || subject.iss.replace(/\/$/, '') !== ISSUER) return null;
  const uid = readUid(subject.sub);
  if (!uid || (payload.sub !== undefined && top !== uid)) return null;
  return uid;
}

/* ---------- 처리 ---------- */

// 카카오가 서명한 알림을 받았지만 아무것도 지우지 않은 경우, 이유를 남깁니다(202로 답한 것과 400으로 답한 것 모두).
// (남기지 않으면, 카카오가 보내는 실제 모양이 예상과 다를 때 모든 해제 알림이 조용히 사라져도 알 수 없습니다.)
// 서명 확인 전의 거부 기록(webhook_rejected)과 종류를 나눠 둡니다. 그쪽은 누구나 쓰레기 요청으로 하루치 기록 한도를 채울 수 있습니다.
//  subject: 대상을 읽을 수 없음 / no_account: 그런 로그인이 없음 / stale: 알림보다 나중에 다시 로그인함 / repeat: 이미 처리한 알림
//  changed: 확인과 삭제 사이에 상태가 바뀜(그 사이 다시 로그인했거나, 같은 알림이 동시에 처리됨)
//  no_events: 이벤트 목록이 없음
const skipped = (env, ctx, why) => logEvent(env, ctx, 'webhook_skipped', { detail: `kakao:${why}` });

// 카카오 로그인이 그 계정의 "처음 가입한 방식"이면 계정을 통째로 지웁니다(글·편지·세션 포함).
// 나중에 덧붙인 방식이면 카카오 로그인만 떼고 모든 기기에서 로그아웃시킵니다.
// expires: 이 알림을 더는 받지 않게 되는 시각(그때까지만 "처리한 알림"으로 기억합니다).
async function removeKakaoLogin(env, ctx, uid, eventAt, expires, reason) {
  // 처리한 알림은 한 번 쓴 값 표(oauth_used)에 표식을 남깁니다. 같은 알림이 다시 와도 두 번 처리하지 않습니다.
  // 표식에는 회원번호를 그대로 쓰지 않고 서버 비밀값을 섞은 해시를 씁니다.
  const marker = await hmac(String(env.SESSION_SECRET), `set:kakao:${uid}:${eventAt}`);
  // 이 시각 이후에 본인 확인을 마친 로그인은 "그 뒤에 다시 연결한 것"으로 봅니다.
  const latest = eventAt + ORDER_MARGIN;

  // seen_at이 없던 때(0)에 만들어진 행도 있을 수 있으므로 만든 시각과 견주어 더 늦은 쪽을 씁니다.
  const row = await env.DB.prepare(
    'SELECT i.id AS id, i.user_id AS userId, MAX(i.seen_at, i.created_at) AS seenAt, ' +
      '(SELECT f.id FROM identities f WHERE f.user_id = i.user_id ORDER BY f.created_at, f.rowid LIMIT 1) AS firstId, ' +
      '(SELECT u.expires_at FROM oauth_used u WHERE u.state_hash = ?3) AS handledUntil ' +
      'FROM identities i WHERE i.provider = ?1 AND i.provider_uid = ?2',
  )
    .bind('kakao', uid, marker)
    .first();
  if (!row) {
    // 지울 것이 없어도 표식은 남깁니다. 이 알림이 다시 올 때, 그 사이에 새로 가입한 계정을 지우지 않게 하기 위해서입니다.
    // 같은 일을 카카오가 더 늦은 발급 시각으로 다시 보냈으면 표식도 그만큼 더 오래 둡니다(같은 토큰이 다시 오면 아무것도 쓰지 않습니다).
    await env.DB.prepare(
      'INSERT INTO oauth_used (state_hash, expires_at) VALUES (?1, ?2) ON CONFLICT (state_hash) DO UPDATE SET expires_at = excluded.expires_at WHERE excluded.expires_at > oauth_used.expires_at',
    )
      .bind(marker, expires)
      .run();
    skipped(env, ctx, 'no_account');
    return;
  }
  if (row.handledUntil !== null && row.handledUntil !== undefined) {
    if (Number(row.handledUntil) < expires) await env.DB.prepare('UPDATE oauth_used SET expires_at = ?2 WHERE state_hash = ?1 AND expires_at < ?2').bind(marker, expires).run();
    skipped(env, ctx, 'repeat');
    return;
  }
  // 이 로그인으로 마지막으로 본인 확인을 마친 때가 이벤트보다 나중이면 지우지 않습니다.
  // 카카오에서 연결을 끊은 사람이 다시 로그인하려면 카카오에서 다시 동의해야 하므로, 그 뒤의 로그인은 "다시 연결한 것"입니다.
  // 늦게 도착한(또는 다시 보낸) 예전 알림이 돌아온 사람의 계정을 지우지 못하게 합니다.
  if (Number(row.seenAt) > latest) {
    skipped(env, ctx, 'stale');
    return;
  }

  // 표식과 삭제는 한 묶음으로 실행합니다. 삭제가 실패하면 표식도 남지 않아, 카카오가 다시 보냈을 때 다시 시도합니다.
  // 위에서 한 확인을 묶음 안에서 한 번 더 합니다. 위의 조회와 이 묶음 사이에 그 사람이 다시 로그인했다면
  // 표식이 들어가지 않고, 표식이 없으면 아래의 삭제는 하나도 실행되지 않습니다.
  const claim = env.DB.prepare(
    'INSERT INTO oauth_used (state_hash, expires_at) SELECT ?1, ?2 WHERE EXISTS (SELECT 1 FROM identities WHERE id = ?3 AND MAX(seen_at, created_at) <= ?4) ON CONFLICT (state_hash) DO NOTHING',
  ).bind(marker, expires, row.id, latest);
  const whole = row.firstId === row.id;
  const [claimed] = await env.DB.batch([
    claim,
    ...(whole
      ? accountDeletion(env, row.userId, marker)
      : [
          env.DB.prepare('DELETE FROM identities WHERE id = ?1 AND EXISTS (SELECT 1 FROM oauth_used WHERE state_hash = ?2)').bind(row.id, marker),
          env.DB.prepare('DELETE FROM sessions WHERE user_id = ?1 AND EXISTS (SELECT 1 FROM oauth_used WHERE state_hash = ?2)').bind(row.userId, marker),
        ]),
  ]);
  if (Number(claimed?.meta?.changes ?? 0) !== 1) {
    skipped(env, ctx, 'changed');
    return;
  }
  if (whole) logEvent(env, ctx, 'account_deleted', { detail: `kakao:${reason}` });
  else logEvent(env, ctx, 'identity_unlinked', { userId: row.userId, detail: `kakao:${reason}` });
}

const accepted = (env) => new Response(null, { status: 202, headers: { ...securityHeaders(env), 'Cache-Control': 'no-store' } });

// POST /api/webhooks/kakao
// 응답은 카카오가 정한 규격을 따릅니다: 검증에 성공하면 본문 없는 202, 검증에 실패하면 400과 { err, description }.
// 잠깐의 문제(공개키를 확인할 수 없음, 요청이 너무 많음)는 400이 아닌 다른 코드로 답해 카카오가 나중에 다시 보내게 합니다.
// charged: 이 요청이 들어올 때 공통 제한(index.js의 throttle)이 센 규칙들.
export async function kakaoWebhook(env, ctx, request, ip, wide, charged = []) {
  const clientId = String(env.KAKAO_CLIENT_ID || '');
  if (!clientId) throw notFound();
  // 브라우저가 보낸 요청은 받지 않습니다(카카오 서버는 이 헤더들을 보내지 않습니다).
  // 다른 쓰기 API가 하는 "같은 사이트에서 온 요청인지" 확인을 이 주소는 건너뛰기 때문에, 대신 여기서 막습니다.
  if (request.headers.has('origin') || request.headers.has('sec-fetch-site')) throw forbidden();

  const rules = [{ key: `hook:${ip}`, limit: 30, window: 60 }];
  if (wide) rules.push({ key: `hookw:${wide}`, limit: 300, window: 60 });
  if (!allowMemory(rules)) throw rateLimited();

  if (!/^application\/secevent\+jwt\s*(;|$)/i.test(request.headers.get('content-type') || '')) throw unsupported();

  const reject = (err, description) => {
    logEvent(env, ctx, 'webhook_rejected', { ip, detail: `kakao:${err}` });
    return json(env, { err, description }, 400);
  };

  let token;
  try {
    token = decoder.decode(await readBytes(request, MAX_SET_BYTES)).trim();
  } catch (error) {
    // 본문이 없는 요청도 카카오가 정한 모양으로 답합니다(너무 큰 본문은 그대로 413).
    if (error instanceof HttpError && error.status === 400) return reject('invalid_request', 'no body');
    throw error;
  }

  const parts = token.split('.');
  if (parts.length !== 3 || parts.some((part) => !/^[A-Za-z0-9_-]+$/.test(part))) return reject('invalid_request', 'not a JWT');
  const header = parsePart(parts[0]);
  const payload = parsePart(parts[1]);
  if (!header || !payload) return reject('invalid_request', 'unreadable token');
  // 알고리즘은 RS256만 받습니다('none'이나 다른 알고리즘으로 바꿔치기 방지).
  // 종류(typ)도 확인합니다. 카카오는 로그인용 ID 토큰도 같은 키로 서명하므로, 그런 토큰을 이벤트로 받지 않기 위해서입니다.
  if (header.alg !== 'RS256' || header.typ !== 'secevent+jwt' || typeof header.kid !== 'string' || header.kid.length < 1 || header.kid.length > 128) {
    return reject('invalid_request', 'unsupported token header');
  }
  if (payload.iss !== ISSUER) return reject('invalid_issuer', 'unexpected issuer');
  const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!audiences.includes(clientId)) return reject('invalid_audience', 'unexpected audience');

  const jwk = await findKey(env, ctx, header.kid);
  if (!jwk) {
    // 모르는 키 번호: 가짜일 수도 있고, 카카오가 키를 막 바꿨을 수도 있습니다. 400(다시 보내지 않음)이 아니라 503으로 답합니다.
    logEvent(env, ctx, 'webhook_rejected', { ip, detail: 'kakao:unknown_key' });
    throw new HttpError(503, 'retry');
  }
  if (!(await verifySignature(jwk, parts))) return reject('invalid_key', 'signature not verified');

  // ----- 여기부터는 카카오가 서명한 내용입니다 -----

  // 발급 시각이 받아 주는 범위 밖이면 거부합니다. 기록은 따로 둔 종류(webhook_expired)에 남깁니다.
  // 가짜 요청과 같은 종류에 두면 쓰레기 요청이 그 종류의 하루치 기록 한도를 채워 이 기록을 묻을 수 있고,
  // webhook_skipped에 두면 오래된 진짜 토큰 하나를 가진 사람이 되풀이해 보내 그쪽 한도를 채울 수 있기 때문입니다.
  const current = now();
  if (!Number.isSafeInteger(payload.iat) || payload.iat > current + CLOCK_SKEW || payload.iat < current - MAX_AGE) {
    logEvent(env, ctx, 'webhook_expired', { ip, detail: 'kakao:bad_time' });
    return json(env, { err: 'invalid_request', description: 'token too old or from the future' }, 400);
  }

  // 카카오가 보낸 진짜 알림은 횟수 제한에서 뺍니다(위에서 센 것을 돌려놓습니다).
  // 가짜 요청은 서명 확인을 통과하지 못하므로 한도가 그대로 적용됩니다.
  // 받아 주는 기간이 지난 토큰도 빼 주지 않습니다(오래된 진짜 토큰을 손에 넣은 사람이 한도 없이 되풀이해 보내지 못하게).
  refundMemory([...rules, ...charged]);

  // 이벤트가 일어난 시각(toe). 없으면 발급 시각을 씁니다.
  const eventAt = Number.isSafeInteger(payload.toe) && payload.toe > 0 ? Math.min(payload.toe, payload.iat) : payload.iat;

  const events = payload.events;
  if (!events || typeof events !== 'object' || Array.isArray(events)) {
    // 카카오가 서명한, 기간 안의 알림을 거부하는 것이므로 webhook_skipped로 기록합니다(응답은 카카오 규격의 400).
    skipped(env, ctx, 'no_events');
    return json(env, { err: 'invalid_request', description: 'no events' }, 400);
  }

  // 처리하지 않는 이벤트는 종류만 기록합니다(어떤 이벤트가 얼마나 오는지 보기 위해). 한 토큰에서 8개까지.
  for (const schema of Object.keys(events).filter((name) => name !== USER_UNLINKED).slice(0, 8)) {
    const name = schema.split('/').pop() ?? '';
    logEvent(env, ctx, 'webhook_event', { detail: `kakao:${/^[a-z-]{1,40}$/.test(name) ? name : 'other'}` });
  }

  // 연결 해제 이벤트는 토큰 안의 순서와 상관없이 직접 찾아 처리합니다.
  if (Object.hasOwn(events, USER_UNLINKED)) {
    const detail = events[USER_UNLINKED];
    const uid = subjectUid(payload, detail);
    if (!uid) {
      skipped(env, ctx, 'subject');
    } else {
      const reason = typeof detail?.reason === 'string' && /^[A-Z_]{1,40}$/.test(detail.reason) ? detail.reason.toLowerCase() : 'unknown';
      await removeKakaoLogin(env, ctx, uid, eventAt, payload.iat + MAX_AGE + CLOCK_SKEW + 60, reason);
    }
  }
  return accepted(env);
}
