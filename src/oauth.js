// 카카오·구글 로그인 (Authorization Code + PKCE + state).
// 받는 정보는 제공자의 고유 ID(와 카카오 닉네임)뿐이고, 제공자가 준 토큰은 저장하지 않습니다.
import { forbidden, notFound } from './errors.js';
import { clearSessionCookie, createSession, destroySession, enforceLimits, getSession, logEvent, sessionCookie } from './store.js';
import { b64url, buildCookie, cookieConfig, fromB64url, hasForbiddenChar, ipHash, newId, now, randomToken, readCookie, redirect, safeEqual, safeNextPath, sha256Hex } from './util.js';

const STATE_TTL = 600;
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

/* ---------- 로그인 시작 ---------- */

export async function startLogin(env, ctx, request, url, name) {
  const config = providerConfig(env, name);
  if (!config) throw notFound();
  // 로그인 시작은 사람이 직접 연 페이지 이동이어야 합니다. 다른 사이트가 이미지·프레임·스크립트·링크로
  // 몰래 부르는 요청은 DB에 아무것도 쓰기 전에 거부합니다(남의 IP 한도를 채우거나 계정 연결을 유도하는 것 방지).
  const dest = request.headers.get('sec-fetch-dest');
  const site = request.headers.get('sec-fetch-site');
  if ((dest !== null && dest !== 'document') || (site !== null && site !== 'same-origin' && site !== 'none')) throw forbidden();
  const ip = await ipHash(env, request);
  await enforceLimits(env, ctx, [{ key: `oauth:${ip}`, limit: 60, window: 600 }], { ip });

  const session = await getSession(env, request);
  // link=1: 이미 로그인한 사람이 다른 로그인 방식을 자기 계정에 연결할 때.
  const linkUserId = url.searchParams.get('link') === '1' && session ? session.userId : null;

  const state = randomToken(32);
  const verifier = randomToken(48);
  const nonce = randomToken(16);
  await env.DB.prepare(
    'INSERT INTO oauth_states (state_hash, provider, code_verifier, nonce, next_path, link_user_id, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)',
  )
    .bind(await sha256Hex(state), name, verifier, nonce, safeNextPath(url.searchParams.get('next')), linkUserId, now() + STATE_TTL)
    .run();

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
  // state를 쿠키에도 넣어, 로그인을 시작한 바로 그 브라우저만 마칠 수 있게 합니다(로그인 CSRF 방지).
  return redirect(env, target.href, [buildCookie(env, cookieConfig(env).oauth, state, STATE_TTL)]);
}

/* ---------- 제공자에게서 사용자 확인 ---------- */

async function postForm(url, fields) {
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: new URLSearchParams(fields),
    signal: AbortSignal.timeout(8000),
  });
  if (!response.ok) return null;
  const data = await response.json().catch(() => null);
  return data && typeof data === 'object' ? data : null;
}

function cleanNickname(value) {
  if (typeof value !== 'string') return null;
  const text = [...value.normalize('NFC')].filter((char) => !hasForbiddenChar(char)).join('').replace(/\s+/g, ' ').trim();
  const chars = [...text].slice(0, 20).join('').trim();
  return chars.length > 0 ? chars : null;
}

async function fetchIdentity(env, config, code, row) {
  const fields = {
    grant_type: 'authorization_code',
    client_id: config.clientId,
    redirect_uri: redirectUri(env, config.name),
    code,
    code_verifier: row.code_verifier,
  };
  if (config.clientSecret) fields.client_secret = config.clientSecret;
  const token = await postForm(config.tokenUrl, fields);
  if (!token) return null;

  if (config.name === 'kakao') {
    if (typeof token.access_token !== 'string') return null;
    const response = await fetch(config.userUrl, {
      headers: { Authorization: `Bearer ${token.access_token}`, Accept: 'application/json' },
      signal: AbortSignal.timeout(8000),
    });
    if (!response.ok) return null;
    const user = await response.json().catch(() => null);
    const uid = user && (typeof user.id === 'number' || typeof user.id === 'string') ? String(user.id) : '';
    if (!/^\d{1,20}$/.test(uid)) return null;
    const nickname = cleanNickname(user.kakao_account?.profile?.nickname) ?? cleanNickname(user.properties?.nickname);
    return { uid, nickname };
  }

  // 구글: ID 토큰을 구글 토큰 주소에서 HTTPS로 직접 받았으므로 발급자·대상·만료·nonce를 확인합니다.
  if (typeof token.id_token !== 'string') return null;
  const parts = token.id_token.split('.');
  if (parts.length !== 3) return null;
  let claims;
  try {
    claims = JSON.parse(decoder.decode(fromB64url(parts[1])));
  } catch {
    return null;
  }
  if (!claims || typeof claims !== 'object') return null;
  if (claims.iss !== 'https://accounts.google.com' && claims.iss !== 'accounts.google.com') return null;
  if (claims.aud !== config.clientId) return null;
  if (typeof claims.exp !== 'number' || claims.exp <= now()) return null;
  if (typeof claims.nonce !== 'string' || !safeEqual(claims.nonce, row.nonce)) return null;
  if (typeof claims.sub !== 'string' || !/^[0-9]{1,255}$/.test(claims.sub)) return null;
  return { uid: claims.sub, nickname: null };
}

/* ---------- 로그인 마무리 ---------- */

export async function finishLogin(env, ctx, request, url, name) {
  const config = providerConfig(env, name);
  if (!config) throw notFound();
  const ip = await ipHash(env, request);

  const cookies = cookieConfig(env);
  const clearOauth = buildCookie(env, cookies.oauth, '', 0);
  const fail = (reason) => {
    logEvent(env, ctx, 'login_failed', { ip, detail: `${name}:${reason}` });
    return redirect(env, `/login?error=${reason}`, [clearOauth]);
  };

  const state = url.searchParams.get('state') || '';
  const cookieState = readCookie(request, cookies.oauth) || '';
  // 형식이 틀리거나 쿠키와 맞지 않는 요청은 DB를 건드리기 전에 거부합니다.
  if (!/^[A-Za-z0-9_-]{43}$/.test(state) || !safeEqual(state, cookieState)) return fail('state');
  await enforceLimits(env, ctx, [{ key: `oauth:${ip}`, limit: 60, window: 600 }], { ip });

  // state는 한 번만 쓸 수 있습니다. 읽으면서 지웁니다.
  const row = await env.DB.prepare(
    'DELETE FROM oauth_states WHERE state_hash = ?1 AND provider = ?2 AND expires_at > ?3 RETURNING code_verifier, nonce, next_path, link_user_id',
  )
    .bind(await sha256Hex(state), name, now())
    .first();
  if (!row) return fail('state');

  if (url.searchParams.get('error')) return fail('cancelled');
  const code = url.searchParams.get('code') || '';
  if (code.length < 1 || code.length > 2048) return fail('code');

  let identity = null;
  try {
    identity = await fetchIdentity(env, config, code, row);
  } catch {
    identity = null;
  }
  if (!identity) return fail('provider');

  const existing = await env.DB.prepare('SELECT user_id AS userId FROM identities WHERE provider = ?1 AND provider_uid = ?2')
    .bind(name, identity.uid)
    .first();
  const session = await getSession(env, request);

  // 다른 로그인 방식 연결: 시작할 때의 계정으로 지금도 로그인돼 있어야 합니다.
  if (row.link_user_id) {
    if (!session || session.userId !== row.link_user_id) return fail('link');
    if (existing && existing.userId !== session.userId) return fail('linked_elsewhere');
    if (!existing) {
      // 한 계정에 같은 서비스의 로그인은 하나만 연결할 수 있습니다.
      const same = await env.DB.prepare('SELECT 1 AS found FROM identities WHERE user_id = ?1 AND provider = ?2').bind(session.userId, name).first();
      if (same) return fail('link');
      await env.DB.prepare('INSERT INTO identities (id, user_id, provider, provider_uid, created_at) VALUES (?1, ?2, ?3, ?4, ?5)')
        .bind(newId(), session.userId, name, identity.uid, now())
        .run();
    }
    return redirect(env, '/account', [clearOauth]);
  }

  let userId = existing?.userId ?? null;
  let isNew = false;
  if (!userId) {
    if (env.SIGNUPS_ENABLED !== 'true') return fail('closed');
    userId = newId();
    isNew = true;
    const created = now();
    await env.DB.batch([
      env.DB.prepare('INSERT INTO users (id, nickname, created_at) VALUES (?1, ?2, ?3)').bind(userId, identity.nickname ?? '방문자', created),
      env.DB.prepare('INSERT INTO identities (id, user_id, provider, provider_uid, created_at) VALUES (?1, ?2, ?3, ?4, ?5)').bind(
        newId(),
        userId,
        name,
        identity.uid,
        created,
      ),
    ]);
  }

  // 세션 고정 방지: 로그인할 때마다 이전 세션을 버리고 새로 발급합니다.
  if (session) await destroySession(env, session.token);
  const token = await createSession(env, userId);
  const next = isNew && !identity.nickname ? '/account?new=1' : row.next_path;
  return redirect(env, safeNextPath(next.split('?')[0]) + (next.includes('?new=1') ? '?new=1' : ''), [clearOauth, sessionCookie(env, token)]);
}

export { clearSessionCookie };
