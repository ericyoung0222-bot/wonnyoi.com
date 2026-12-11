// 카카오·구글 로그인 (Authorization Code + PKCE + state).
// 받는 정보는 제공자의 고유 ID(와 카카오 닉네임)뿐이고, 제공자가 준 토큰은 저장하지 않습니다.
import { HttpError, forbidden, notFound } from './errors.js';
import { allowMemory, createSession, destroySession, enforceLimits, getSession, logEvent, sessionCookie } from './store.js';
import { b64url, buildCookie, cleanProviderNickname, cookieConfig, fromB64url, hmac, newId, now, openJson, randomToken, readCookie, redirect, safeEqual, safeNextPath, sealJson, sha256Hex } from './util.js';

const STATE_TTL = 600;
// 다른 로그인 방식을 연결하려면 로그인한 지 10분 안이어야 합니다(잠깐 빌린 세션으로 몰래 연결하는 것 방지).
export const LINK_FRESH = 600;
const decoder = new TextDecoder();

function providerConfig(env, name) {
  const dev = !String(env.APP_ORIGIN).startsWith('https://');
  // 주소 바꿔치기(모의 로그인 서버)는 로컬 개발에서만 허용합니다.
  const pick = (override, fallback) => (dev && override ? String(override) : fallback);
  if (name === 'kakao' && env.KAKAO_CLIENT_ID) {
    return {
      name,
      clientId: String(env.KAKAO_CLIENT_ID),
      clientSecret: env.KAKAO_CLIENT_SECRET ? String(env.KAKAO_CLIENT_SECRET) : '',
      authUrl: pick(env.KAKAO_AUTH_URL, 'https://kauth.kakao.com/oauth/authorize'),
      tokenUrl: pick(env.KAKAO_TOKEN_URL, 'https://kauth.kakao.com/oauth/token'),
      userUrl: pick(env.KAKAO_USER_URL, 'https://kapi.kakao.com/v2/user/me'),
      scope: 'profile_nickname',
    };
  }
  if (name === 'google' && env.GOOGLE_CLIENT_ID) {
    return {
      name,
      clientId: String(env.GOOGLE_CLIENT_ID),
      clientSecret: env.GOOGLE_CLIENT_SECRET ? String(env.GOOGLE_CLIENT_SECRET) : '',
      authUrl: pick(env.GOOGLE_AUTH_URL, 'https://accounts.google.com/o/oauth2/v2/auth'),
      tokenUrl: pick(env.GOOGLE_TOKEN_URL, 'https://oauth2.googleapis.com/token'),
      scope: /^openid( (email|profile))*$/.test(String(env.GOOGLE_SCOPE || '')) ? String(env.GOOGLE_SCOPE) : 'openid',
    };
  }
  return null;
}

export const enabledProviders = (env) => ['kakao', 'google'].filter((name) => providerConfig(env, name));

// 리다이렉트 주소는 코드에 고정된 이 한 가지만 씁니다.
const redirectUri = (env, name) => `${env.APP_ORIGIN}/api/auth/${name}/callback`;

async function pkceChallenge(verifier) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  return b64url(new Uint8Array(digest));
}

// IP 기준의 메모리 제한 규칙. wide는 IPv6의 넓은 묶음(/48)이고 한도를 10배로 둡니다.
const ipRules = (prefix, ip, wide, limit, window) => {
  const rules = [{ key: `${prefix}:${ip}`, limit, window }];
  if (wide) rules.push({ key: `${prefix}w:${wide}`, limit: limit * 10, window });
  return rules;
};

/* ---------- 로그인 시작 ---------- */

// 이 단계는 DB에 아무것도 쓰지 않습니다. 진행 상태(state, PKCE 값, 돌아갈 경로)는 서버만 열 수 있게
// 암호화해서 쿠키에 담습니다. 로그인하지 않은 요청을 아무리 보내도 DB 쓰기 한도가 줄지 않습니다.
export async function startLogin(env, ctx, request, url, name, ip, wide) {
  const config = providerConfig(env, name);
  if (!config) throw notFound();
  // 로그인 시작은 사람이 직접 연 페이지 이동이어야 합니다. 다른 사이트가 이미지·프레임·스크립트·링크로
  // 몰래 부르는 요청은 거부합니다(남의 IP 한도를 채우거나 계정 연결을 유도하는 것 방지).
  const dest = request.headers.get('sec-fetch-dest');
  const site = request.headers.get('sec-fetch-site');
  if ((dest !== null && dest !== 'document') || (site !== null && site !== 'same-origin' && site !== 'none')) throw forbidden();
  if (env.LOGINS_ENABLED !== 'true') return redirect(env, '/login?error=closed');
  if (!allowMemory(ipRules('oauth', ip, wide, 60, 600))) return redirect(env, '/login?error=rate');

  // link=1: 이미 로그인한 사람이 다른 로그인 방식을 자기 계정에 연결할 때. 방금 로그인한 세션이어야 합니다.
  let linkUserId = null;
  if (url.searchParams.get('link') === '1') {
    const session = await getSession(env, request);
    // 세션이 끝난 줄 모르고 연결 버튼을 누른 경우: 그대로 진행하면 새 계정이 따로 만들어지므로 먼저 로그인하게 합니다.
    if (!session) return redirect(env, '/login?next=/account');
    if (now() - session.createdAt > LINK_FRESH) return redirect(env, '/account?notice=relogin');
    // 방식을 해제한 뒤 하루 동안은 새로 연결할 수 없습니다(떼고 바로 다른 것을 붙이는 바꿔치기 방지).
    if (session.relinkAfter > now()) return redirect(env, '/account?notice=link_wait');
    linkUserId = session.userId;
  }

  const state = randomToken(32);
  const verifier = randomToken(48);
  const nonce = randomToken(16);
  const sealed = await sealJson(env, 'oauth', {
    s: state,
    v: verifier,
    n: nonce,
    x: safeNextPath(url.searchParams.get('next')),
    l: linkUserId,
    p: name,
    e: now() + STATE_TTL,
  });

  const target = new URL(config.authUrl);
  target.searchParams.set('client_id', config.clientId);
  target.searchParams.set('redirect_uri', redirectUri(env, name));
  target.searchParams.set('response_type', 'code');
  target.searchParams.set('scope', config.scope);
  target.searchParams.set('state', state);
  target.searchParams.set('code_challenge', await pkceChallenge(verifier));
  target.searchParams.set('code_challenge_method', 'S256');
  if (name === 'google') {
    target.searchParams.set('nonce', nonce);
    target.searchParams.set('prompt', 'select_account');
  }
  // 이 쿠키를 가진 브라우저, 곧 로그인을 시작한 바로 그 브라우저만 마칠 수 있습니다(로그인 CSRF 방지).
  return redirect(env, target.href, [buildCookie(env, cookieConfig(env).oauth, sealed, STATE_TTL)]);
}

/* ---------- 제공자에게서 사용자 확인 ---------- */

async function postForm(url, fields) {
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: new URLSearchParams(fields),
    signal: AbortSignal.timeout(8000),
  });
  const data = await response.json().catch(() => null);
  return { ok: response.ok, status: response.status, data: data && typeof data === 'object' ? data : null };
}

// 로그인 서비스가 거절한 이유를 기록용 짧은 코드로 줄입니다(예: KOE010, invalid_grant, http401).
// 응답 본문은 남기지 않습니다. 정해진 글자만 통과시켜 기록에 엉뚱한 글이 들어가지 않게 합니다.
function refusalCode(reply) {
  for (const value of [reply.data?.error_code, reply.data?.error]) {
    if (typeof value === 'string' && /^[A-Za-z0-9_]{1,24}$/.test(value)) return value;
  }
  return `http${reply.status}`;
}

// note(단계:이유)는 실패했을 때 어디서 막혔는지 보안 기록에 남기기 위한 것입니다.
async function fetchIdentity(env, config, code, pending, note) {
  const stop = (why) => {
    note(why);
    return null;
  };
  const fields = {
    grant_type: 'authorization_code',
    client_id: config.clientId,
    redirect_uri: redirectUri(env, config.name),
    code,
    code_verifier: pending.v,
  };
  if (config.clientSecret) fields.client_secret = config.clientSecret;
  note('token:network');
  const reply = await postForm(config.tokenUrl, fields);
  if (!reply.ok) return stop(`token:${refusalCode(reply)}`);
  const token = reply.data;
  if (!token) return stop('token:body');

  if (config.name === 'kakao') {
    if (typeof token.access_token !== 'string') return stop('token:body');
    note('user:network');
    const response = await fetch(config.userUrl, {
      headers: { Authorization: `Bearer ${token.access_token}`, Accept: 'application/json' },
      signal: AbortSignal.timeout(8000),
    });
    if (!response.ok) return stop(`user:http${response.status}`);
    const user = await response.json().catch(() => null);
    // 숫자 ID는 정확히 표현되는 범위(2^53 미만)만 받습니다. 그보다 크면 서로 다른 ID가 같은 수로 읽혀
    // 남의 계정과 겹칠 수 있습니다.
    let uid = '';
    if (typeof user?.id === 'number') uid = Number.isSafeInteger(user.id) ? String(user.id) : '';
    else if (typeof user?.id === 'string') uid = user.id;
    if (!/^[1-9]\d{0,19}$/.test(uid)) return stop('user:id');
    const nickname = cleanProviderNickname(user.kakao_account?.profile?.nickname) ?? cleanProviderNickname(user.properties?.nickname);
    return { uid, nickname };
  }

  // 구글: ID 토큰을 구글 토큰 주소에서 HTTPS로 직접 받았으므로 발급자·대상·만료·nonce를 확인합니다.
  if (typeof token.id_token !== 'string') return stop('token:body');
  const parts = token.id_token.split('.');
  if (parts.length !== 3) return stop('idtoken:shape');
  let claims;
  try {
    claims = JSON.parse(decoder.decode(fromB64url(parts[1])));
  } catch {
    return stop('idtoken:shape');
  }
  if (!claims || typeof claims !== 'object') return stop('idtoken:shape');
  if (claims.iss !== 'https://accounts.google.com' && claims.iss !== 'accounts.google.com') return stop('idtoken:iss');
  if (claims.aud !== config.clientId) return stop('idtoken:aud');
  if (typeof claims.exp !== 'number' || claims.exp <= now()) return stop('idtoken:exp');
  if (typeof claims.nonce !== 'string' || !safeEqual(claims.nonce, pending.n)) return stop('idtoken:nonce');
  if (typeof claims.sub !== 'string' || !/^[0-9]{1,255}$/.test(claims.sub)) return stop('idtoken:sub');
  return { uid: claims.sub, nickname: null };
}

const findIdentity = (env, name, uid) =>
  env.DB.prepare('SELECT user_id AS userId FROM identities WHERE provider = ?1 AND provider_uid = ?2').bind(name, uid).first();

// 로그인 서비스가 방금 본인을 확인해 준 로그인을 찾으면서, 확인한 시각(seen_at)을 함께 남깁니다.
// 카카오의 "연결 해제" 알림이 이 시각보다 앞선 일이면 처리하지 않습니다(webhook.js).
// 세션을 만들 때가 아니라 여기서 남기는 이유: 그 사이 DB를 여러 번 오가는 동안 늦게 온 알림이 처리되면,
// 카카오에서 방금 다시 동의하고 돌아온 사람의 계정이 지워지기 때문입니다.
const confirmIdentity = (env, name, uid) =>
  env.DB.prepare('UPDATE identities SET seen_at = MAX(seen_at, ?3) WHERE provider = ?1 AND provider_uid = ?2 RETURNING user_id AS userId').bind(name, uid, now()).first();

const randomMark = () => [...crypto.getRandomValues(new Uint8Array(3))].map((byte) => byte.toString(16).padStart(2, '0')).join('');

/* ---------- 로그인 마무리 ---------- */

export async function finishLogin(env, ctx, request, url, name, ip, wide) {
  const config = providerConfig(env, name);
  if (!config) throw notFound();

  const cookies = cookieConfig(env);
  const clearOauth = buildCookie(env, cookies.oauth, '', 0);
  const bounce = (reason) => redirect(env, `/login?error=${reason}`, [clearOauth]);
  const fail = (reason, userId = null) => {
    logEvent(env, ctx, 'login_failed', { ip, userId, detail: `${name}:${reason}` });
    return bounce(reason);
  };

  if (env.LOGINS_ENABLED !== 'true') return bounce('closed');

  // 쿠키를 열 수 없거나, 주소의 state와 다르거나, 다른 서비스용이거나, 시간이 지났으면 DB를 건드리지 않고 거부합니다.
  const state = url.searchParams.get('state') || '';
  const pending = await openJson(env, 'oauth', readCookie(request, cookies.oauth) || '');
  if (
    !/^[A-Za-z0-9_-]{43}$/.test(state) ||
    !pending ||
    pending.p !== name ||
    typeof pending.s !== 'string' ||
    !safeEqual(state, pending.s) ||
    typeof pending.v !== 'string' ||
    typeof pending.n !== 'string' ||
    typeof pending.e !== 'number' ||
    pending.e <= now()
  ) {
    return fail('state');
  }
  // 횟수는 이 사이트가 발급한 진행 쿠키를 가진 요청만 셉니다. 다른 사이트가 방문자의 브라우저로
  // 가짜 콜백을 보내 그 방문자의 로그인 횟수를 채우지 못하게 하기 위해서입니다.
  if (!allowMemory(ipRules('oauthcb', ip, wide, 30, 600))) return bounce('rate');

  if (url.searchParams.get('error')) return fail('cancelled');
  const code = url.searchParams.get('code') || '';
  if (code.length < 1 || code.length > 2048) return fail('code');

  let identity = null;
  let stoppedAt = 'unknown';
  try {
    identity = await fetchIdentity(env, config, code, pending, (why) => {
      stoppedAt = why;
    });
  } catch {
    identity = null;
  }
  if (!identity) {
    // 화면에는 "provider"만 보여 주고, 어느 단계에서 어떤 코드로 막혔는지는 기록에만 남깁니다.
    logEvent(env, ctx, 'login_failed', { ip, detail: `${name}:provider:${stoppedAt}` });
    return bounce('provider');
  }
  // 한 계정으로 로그인을 끝없이 되풀이하는 것을 막습니다(로그인할 때마다 세션 행이 생기기 때문입니다).
  // 한 로그인으로 되풀이할 수 있는 횟수: 1시간 10번(메모리), 하루 30번(DB).
  // 로그인할 때마다 세션 행이 생기므로, 메모리 제한이 비워져도 하루 상한은 남게 합니다.
  // 횟수표의 키에는 회원번호를 그대로 쓰지 않고, 서버 비밀값을 섞은 해시를 씁니다.
  // (회원번호는 숫자라서 단순 해시는 DB만 읽을 수 있어도 되돌릴 수 있습니다.)
  const identityKey = (await hmac(String(env.SESSION_SECRET), `id:${name}:${identity.uid}`)).slice(0, 22);
  const limited = async (rules, fields) => {
    try {
      await enforceLimits(env, ctx, rules, fields);
      return false;
    } catch (error) {
      if (error instanceof HttpError && error.status === 429) return true;
      throw error;
    }
  };
  if (!allowMemory([{ key: `login:${identityKey}`, limit: 10, window: 3600 }], { byAccount: true })) return bounce('rate');
  if (await limited([{ key: `loginid:${identityKey}`, limit: 30, window: 86400 }], { ip })) return bounce('rate');

  // state는 한 번만 쓸 수 있습니다. 로그인 서비스가 본인을 확인해 준 뒤에만 기록하므로,
  // 확인되지 않은 요청은 여기까지 와도 DB에 쓰지 못합니다.
  const used = await env.DB.prepare('INSERT INTO oauth_used (state_hash, expires_at) VALUES (?1, ?2) ON CONFLICT (state_hash) DO NOTHING')
    .bind(await sha256Hex(state), pending.e + 60)
    .run();
  if (used.meta.changes !== 1) return fail('state');

  let existing = await confirmIdentity(env, name, identity.uid);
  const session = await getSession(env, request);

  // 다른 로그인 방식 연결: 시작할 때의 계정으로 지금도 로그인돼 있고, 그 로그인이 방금 한 것이어야 합니다.
  if (pending.l) {
    if (!session) return fail('link');
    // 로그인한 채로 실패했으면 계정 화면에서 이유를 보여 줍니다(로그인 화면은 로그인한 사람을 곧바로 계정 화면으로 넘깁니다).
    const failLink = (reason) => {
      logEvent(env, ctx, 'login_failed', { ip, userId: session.userId, detail: `${name}:${reason}` });
      return redirect(env, `/account?notice=${reason}`, [clearOauth]);
    };
    if (session.userId !== pending.l) return failLink('link');
    if (now() - session.createdAt > LINK_FRESH + STATE_TTL) return failLink('relogin');
    if (session.relinkAfter > now()) return failLink('link_wait');
    if (existing && existing.userId !== session.userId) return failLink('linked_elsewhere');
    if (!existing) {
      if (env.SIGNUPS_ENABLED !== 'true') return failLink('closed');
      // 한 계정에 같은 서비스의 로그인은 하나만 연결할 수 있습니다.
      const same = await env.DB.prepare('SELECT 1 AS found FROM identities WHERE user_id = ?1 AND provider = ?2').bind(session.userId, name).first();
      if (same) return failLink('link');
      // 연결은 한 계정에 하루 3번까지(연결과 해제를 되풀이해 DB 쓰기를 늘리는 것 방지).
      if (await limited([{ key: `link:${session.userId}`, limit: 3, window: 86400 }], { ip, userId: session.userId })) return failLink('rate');
      try {
        // 동시에 두 번 들어와도 DB의 유일 조건이 하나만 남깁니다.
        await env.DB.prepare('INSERT INTO identities (id, user_id, provider, provider_uid, created_at, seen_at) VALUES (?1, ?2, ?3, ?4, ?5, ?5)')
          .bind(newId(), session.userId, name, identity.uid, now())
          .run();
      } catch {
        return failLink('link');
      }
      logEvent(env, ctx, 'identity_linked', { ip, userId: session.userId, detail: name });
    }
    return redirect(env, '/account', [clearOauth]);
  }

  let userId = existing?.userId ?? null;
  let isNew = false;
  if (!userId) {
    if (env.SIGNUPS_ENABLED !== 'true') return fail('closed');
    // 가입 → 삭제 → 다시 가입을 되풀이해 DB 쓰기와 계정별 한도를 계속 새로 받는 것을 막습니다.
    // 같은 로그인은 하루 3번, 같은 주소에서는 하루 20번까지 새로 가입할 수 있습니다.
    const tooMany = await limited(
      [
        { key: `signupid:${identityKey}`, limit: 3, window: 86400 },
        { key: `signup:${ip}`, limit: 20, window: 86400 },
      ],
      { ip },
    );
    if (tooMany) return bounce('rate');
    userId = newId();
    const created = now();
    try {
      await env.DB.batch([
        env.DB.prepare('INSERT INTO users (id, nickname, mark, created_at) VALUES (?1, ?2, ?3, ?4)').bind(userId, identity.nickname ?? '방문자', randomMark(), created),
        env.DB.prepare('INSERT INTO identities (id, user_id, provider, provider_uid, created_at, seen_at) VALUES (?1, ?2, ?3, ?4, ?5, ?5)').bind(newId(), userId, name, identity.uid, created),
      ]);
      isNew = true;
    } catch (error) {
      // 같은 사람의 첫 로그인이 동시에 두 번 들어온 경우: 먼저 만들어진 계정을 씁니다.
      existing = await findIdentity(env, name, identity.uid);
      if (!existing) throw error;
      userId = existing.userId;
    }
  }

  // 세션 고정 방지: 로그인할 때마다 이전 세션을 버리고 새로 발급합니다.
  if (session) await destroySession(env, session.token);
  // 이 로그인 방식이 그 사이에 계정에서 해제됐다면 세션은 만들어지지 않습니다.
  const token = await createSession(env, userId, name, identity.uid);
  if (!token) return fail('provider');
  const next = typeof pending.x === 'string' ? safeNextPath(pending.x) : '/';
  return redirect(env, isNew && !identity.nickname ? '/account?new=1' : next, [clearOauth, sessionCookie(env, token)]);
}
