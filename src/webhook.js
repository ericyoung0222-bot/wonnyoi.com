// 카카오 "계정 상태 변경 웹훅" 받기.
// 사용자가 카카오 쪽(카카오계정의 "연결된 서비스 관리" 등)에서 이 사이트와의 연결을 끊거나 카카오계정을 지우면,
// 카카오가 그 사실을 서명한 토큰(SET, RS256 JWT)에 담아 이 주소로 보냅니다. 받으면 그 사람의 정보를 지웁니다.
//
// 이 주소는 로그인 없이 누구나 부를 수 있습니다. 그래서 카카오의 서명이 확인되기 전에는 DB를 읽지도 쓰지도 않습니다.
// 어드민 키를 쓰는 예전 방식("연결 해제 웹훅")을 쓰지 않는 이유: 앱 전체를 조작할 수 있는 어드민 키를
// 서버에 두지 않아도 되고, 카카오의 공개키만으로 진짜인지 확인할 수 있기 때문입니다.
import { HttpError, forbidden, notFound, rateLimited, unsupported } from './errors.js';
import { accountDeletion, allowMemory, logEvent } from './store.js';
import { fromB64url, json, now, readBytes, securityHeaders } from './util.js';

const ISSUER = 'https://kauth.kakao.com';
const JWKS_URL = `${ISSUER}/.well-known/jwks.json`;
const USER_UNLINKED = 'https://schemas.openid.net/secevent/oauth/event-type/user-unlinked';
// 카카오가 보내는 토큰은 1KB 안팎입니다.
const MAX_SET_BYTES = 8 * 1024;
// 발급된 지 하루가 넘은 토큰은 받지 않습니다(카카오의 재전송은 2시간 남짓 안에 끝납니다).
const MAX_AGE = 86400;
const CLOCK_SKEW = 300;
// 이벤트보다 이만큼 넘게 뒤에 만들어진 로그인은 "그 뒤에 다시 연결한 것"으로 보고 건드리지 않습니다.
const ORDER_MARGIN = 60;
const KEY_TTL = 3600;

const decoder = new TextDecoder();
const encoder = new TextEncoder();

/* ---------- 카카오 공개키 ---------- */

// 공개키는 한 시간 기억합니다. 다시 받는 것은 성공 뒤 1분, 실패 뒤 30초에 한 번까지만 합니다.
// (가짜 토큰을 퍼부어 카카오로 나가는 요청을 늘리지 못하게 하기 위해서입니다.)
let keyCache = { at: 0, keys: [], nextTry: 0 };

// 로컬 테스트 전용: 기억해 둔 공개키를 비웁니다.
export function resetWebhookKeysForTests() {
  keyCache = { at: 0, keys: [], nextTry: 0 };
}

function jwksUrl(env) {
  const dev = !String(env.APP_ORIGIN).startsWith('https://');
  // 주소 바꿔치기는 로컬 개발에서만 허용합니다.
  return dev && env.KAKAO_JWKS_URL ? String(env.KAKAO_JWKS_URL) : JWKS_URL;
}

// 돌려주는 값: { jwk, certain }.
// certain이 false면 "지금은 확인할 수 없음"입니다(공개키를 받지 못했거나, 방금 받으려다 실패함).
async function findKey(env, kid) {
  const current = now();
  const pick = () =>
    keyCache.keys.find((key) => key.kid === kid && key.kty === 'RSA' && (key.use === undefined || key.use === 'sig') && (key.alg === undefined || key.alg === 'RS256')) ?? null;

  if (keyCache.keys.length > 0 && current - keyCache.at < KEY_TTL) {
    const jwk = pick();
    if (jwk) return { jwk, certain: true };
  }
  if (current >= keyCache.nextTry) {
    keyCache.nextTry = current + 30;
    try {
      // 카카오는 3초 안에 응답을 받아야 하므로 오래 기다리지 않습니다.
      const response = await fetch(jwksUrl(env), { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(2500) });
      const data = response.ok ? await response.json() : null;
      const keys = Array.isArray(data?.keys) ? data.keys.filter((key) => key && typeof key === 'object').slice(0, 20) : [];
      if (keys.length > 0) keyCache = { at: current, keys, nextTry: current + 60 };
    } catch {
      // 받지 못했으면 아래에서 "지금은 확인할 수 없음"으로 처리합니다.
    }
  }
  // 방금(1분 안에) 받은 목록에도 없는 키 번호라면 카카오의 키가 아니라고 봅니다.
  const recent = keyCache.keys.length > 0 && current - keyCache.at < 60;
  return { jwk: recent ? pick() : null, certain: recent };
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

// 카카오 로그인이 그 계정의 "처음 가입한 방식"이면 계정을 통째로 지웁니다(글·편지·세션 포함).
// 나중에 덧붙인 방식이면 카카오 로그인만 떼고 모든 기기에서 로그아웃시킵니다.
async function removeKakaoLogin(env, ctx, uid, eventAt, reason) {
  const row = await env.DB.prepare(
    'SELECT i.id AS id, i.user_id AS userId, i.created_at AS createdAt, ' +
      '(SELECT f.id FROM identities f WHERE f.user_id = i.user_id ORDER BY f.created_at, f.rowid LIMIT 1) AS firstId ' +
      'FROM identities i WHERE i.provider = ?1 AND i.provider_uid = ?2',
  )
    .bind('kakao', uid)
    .first();
  if (!row) return;
  // 이벤트가 일어난 뒤에 새로 만들어진 로그인은 지우지 않습니다. 늦게 도착한(또는 누가 다시 보낸) 예전 알림이
  // 그 뒤에 다시 가입한 계정을 지우지 못하게 하기 위해서입니다.
  if (Number(row.createdAt) > eventAt + ORDER_MARGIN) return;

  if (row.firstId === row.id) {
    await env.DB.batch(accountDeletion(env, row.userId));
    logEvent(env, ctx, 'account_deleted', { detail: `kakao:${reason}` });
    return;
  }
  await env.DB.batch([
    env.DB.prepare('DELETE FROM identities WHERE id = ?1').bind(row.id),
    env.DB.prepare('DELETE FROM sessions WHERE user_id = ?1').bind(row.userId),
  ]);
  logEvent(env, ctx, 'identity_unlinked', { userId: row.userId, detail: `kakao:${reason}` });
}

const accepted = (env) => new Response(null, { status: 202, headers: { ...securityHeaders(env), 'Cache-Control': 'no-store' } });

// POST /api/webhooks/kakao
// 응답은 카카오가 정한 규격을 따릅니다: 검증에 성공하면 본문 없는 202, 검증에 실패하면 400과 { err, description }.
// 잠깐의 문제(공개키를 받지 못함, 요청이 너무 많음)는 400이 아닌 다른 코드로 답해 카카오가 나중에 다시 보내게 합니다.
export async function kakaoWebhook(env, ctx, request, ip, wide) {
  const clientId = String(env.KAKAO_CLIENT_ID || '');
  if (!clientId) throw notFound();
  // 브라우저가 보낸 요청은 받지 않습니다(카카오 서버는 이 헤더들을 보내지 않습니다).
  // 다른 쓰기 API가 하는 "같은 사이트에서 온 요청인지" 확인을 이 주소는 건너뛰기 때문에, 대신 여기서 막습니다.
  if (request.headers.has('origin') || request.headers.has('sec-fetch-site')) throw forbidden();

  const rules = [{ key: `hook:${ip}`, limit: 30, window: 60 }];
  if (wide) rules.push({ key: `hookw:${wide}`, limit: 300, window: 60 });
  if (!allowMemory(rules)) throw rateLimited();

  if (!/^application\/secevent\+jwt\s*(;|$)/i.test(request.headers.get('content-type') || '')) throw unsupported();
  const token = decoder.decode(await readBytes(request, MAX_SET_BYTES)).trim();

  const reject = (err, description) => {
    logEvent(env, ctx, 'webhook_rejected', { ip, detail: `kakao:${err}` });
    return json(env, { err, description }, 400);
  };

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

  const { jwk, certain } = await findKey(env, header.kid);
  if (!jwk && !certain) throw new HttpError(503, 'retry');
  if (!jwk || !(await verifySignature(jwk, parts))) return reject('invalid_key', 'signature not verified');

  // ----- 여기부터는 카카오가 서명한 내용입니다 -----

  const current = now();
  if (!Number.isSafeInteger(payload.iat) || payload.iat > current + CLOCK_SKEW || payload.iat < current - MAX_AGE) {
    return reject('invalid_request', 'token too old or from the future');
  }
  // 이벤트가 일어난 시각(toe). 없으면 발급 시각을 씁니다.
  const eventAt = Number.isSafeInteger(payload.toe) && payload.toe > 0 ? Math.min(payload.toe, payload.iat) : payload.iat;

  const events = payload.events;
  if (!events || typeof events !== 'object' || Array.isArray(events)) return reject('invalid_request', 'no events');

  for (const [schema, detail] of Object.entries(events).slice(0, 8)) {
    if (schema !== USER_UNLINKED) {
      // 처리하지 않는 이벤트는 종류만 기록합니다(어떤 이벤트가 얼마나 오는지 보기 위해).
      const name = schema.split('/').pop() ?? '';
      logEvent(env, ctx, 'webhook_event', { detail: `kakao:${/^[a-z-]{1,40}$/.test(name) ? name : 'other'}` });
      continue;
    }
    const uid = subjectUid(payload, detail);
    if (!uid) continue;
    const reason = typeof detail?.reason === 'string' && /^[A-Z_]{1,40}$/.test(detail.reason) ? detail.reason.toLowerCase() : 'unknown';
    await removeKakaoLogin(env, ctx, uid, eventAt, reason);
  }
  return accepted(env);
}
