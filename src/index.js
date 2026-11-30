// wonnyoi.com Worker: /api/* 와 /admin 을 처리합니다. 나머지 정적 파일은 Cloudflare가 직접 내보냅니다.
import { requireAdmin, resetAccessCacheForTests } from './access.js';
import { HttpError, closed, forbidden, invalid, notFound, unauthorized } from './errors.js';
import { enabledProviders, finishLogin, startLogin } from './oauth.js';
import { cleanup, clearSessionCookie, csrfFor, destroyAllSessions, enforceLimits, getSession, logEvent, resetMemoryForTests } from './store.js';
import { clientIp, decryptText, encryptText, errorResponse, ipHash, isId, json, newId, now, readJson, readOpenDate, readText, safeEqual, securityHeaders } from './util.js';

const PAGE_SIZE = 20;

/* ---------- 공통 검사 ---------- */

// 쓰기 요청은 이 사이트의 페이지에서 보낸 것만 받습니다(CSRF 방어 1단계).
function assertSameOrigin(env, ctx, request, ip) {
  const origin = request.headers.get('origin');
  const site = request.headers.get('sec-fetch-site');
  if (origin !== env.APP_ORIGIN || (site !== null && site !== 'same-origin')) {
    logEvent(env, ctx, 'csrf_rejected', { ip, detail: 'origin' });
    throw forbidden();
  }
}

// 로그인 확인. 쓰기 요청이면 세션에 묶인 CSRF 토큰도 확인합니다(CSRF 방어 2단계).
async function requireUser(env, ctx, request, ip, { write }) {
  const session = await getSession(env, request);
  if (!session) throw unauthorized();
  if (write) {
    const sent = request.headers.get('x-csrf-token') || '';
    if (!safeEqual(sent, await csrfFor(env, session.token))) {
      logEvent(env, ctx, 'csrf_rejected', { ip, userId: session.userId, detail: 'token' });
      throw forbidden();
    }
  }
  return session;
}

function assertWritesOpen(env) {
  if (env.WRITES_ENABLED !== 'true') throw closed();
}

async function verifyTurnstile(env, ctx, request, token, ip, userId) {
  const reject = () => {
    logEvent(env, ctx, 'bot_check_failed', { ip, userId });
    return new HttpError(403, 'bot_check');
  };
  if (!env.TURNSTILE_SECRET || typeof token !== 'string' || token.length < 1 || token.length > 2048) throw reject();
  const dev = !String(env.APP_ORIGIN).startsWith('https://');
  const url = dev && env.TURNSTILE_VERIFY_URL ? String(env.TURNSTILE_VERIFY_URL) : 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
  let result = null;
  try {
    const response = await fetch(url, {
      method: 'POST',
      body: new URLSearchParams({ secret: String(env.TURNSTILE_SECRET), response: token, remoteip: clientIp(request) }),
      signal: AbortSignal.timeout(8000),
    });
    result = await response.json();
  } catch {
    result = null;
  }
  if (!result || result.success !== true) throw reject();
}

/* ---------- 계정 ---------- */

async function getMe(env, request) {
  const session = await getSession(env, request);
  if (!session) return json(env, { ok: true, data: { user: null } });
  const rows = await env.DB.prepare('SELECT provider FROM identities WHERE user_id = ?1 ORDER BY created_at').bind(session.userId).all();
  return json(env, {
    ok: true,
    data: {
      user: { nickname: session.nickname, providers: rows.results.map((row) => row.provider) },
      csrf: await csrfFor(env, session.token),
    },
  });
}

async function patchMe(env, ctx, request, ip) {
  assertWritesOpen(env);
  const session = await requireUser(env, ctx, request, ip, { write: true });
  const body = await readJson(request);
  const nickname = readText(body, 'nickname', { min: 1, max: 20 });
  await enforceLimits(env, ctx, [{ key: `nick:${session.userId}`, limit: 5, window: 3600 }], { ip, userId: session.userId });
  await env.DB.prepare('UPDATE users SET nickname = ?1 WHERE id = ?2').bind(nickname, session.userId).run();
  return json(env, { ok: true, data: { nickname } });
}

// 계정 삭제: 내가 쓴 글·편지·로그인 방식·세션을 한 번에 지웁니다(되돌릴 수 없음).
async function deleteMe(env, ctx, request, ip) {
  const session = await requireUser(env, ctx, request, ip, { write: true });
  const id = session.userId;
  await env.DB.batch([
    env.DB.prepare('DELETE FROM letters WHERE user_id = ?1').bind(id),
    env.DB.prepare('DELETE FROM guestbook WHERE user_id = ?1').bind(id),
    env.DB.prepare('DELETE FROM sessions WHERE user_id = ?1').bind(id),
    env.DB.prepare('DELETE FROM oauth_states WHERE link_user_id = ?1').bind(id),
    env.DB.prepare('DELETE FROM identities WHERE user_id = ?1').bind(id),
    env.DB.prepare('DELETE FROM users WHERE id = ?1').bind(id),
  ]);
  logEvent(env, ctx, 'account_deleted', { ip });
  return json(env, { ok: true }, 200, [['Set-Cookie', clearSessionCookie(env)]]);
}

async function logout(env, ctx, request, ip) {
  const session = await requireUser(env, ctx, request, ip, { write: true });
  // 이 계정의 모든 기기에서 함께 로그아웃합니다.
  await destroyAllSessions(env, session.userId);
  return json(env, { ok: true }, 200, [['Set-Cookie', clearSessionCookie(env)]]);
}

/* ---------- 방명록 ---------- */

function parseCursor(value) {
  if (value === null || value === '') return null;
  const match = /^(\d{1,12})\.([A-Za-z0-9_-]{22})$/.exec(value);
  if (!match) throw invalid();
  return { at: Number(match[1]), id: match[2] };
}

async function listGuestbook(env, request, url) {
  const cursor = parseCursor(url.searchParams.get('cursor'));
  const session = await getSession(env, request);
  const rows = await env.DB.prepare(
    'SELECT g.id, g.body, g.created_at AS createdAt, g.updated_at AS updatedAt, g.user_id AS userId, u.nickname ' +
      'FROM guestbook g JOIN users u ON u.id = g.user_id ' +
      'WHERE g.hidden_at IS NULL AND (g.created_at < ?1 OR (g.created_at = ?1 AND g.id < ?2)) ' +
      'ORDER BY g.created_at DESC, g.id DESC LIMIT ?3',
  )
    .bind(cursor ? cursor.at : 99999999999, cursor ? cursor.id : '~', PAGE_SIZE + 1)
    .all();
  const page = rows.results.slice(0, PAGE_SIZE);
  const last = page[page.length - 1];
  return json(env, {
    ok: true,
    data: {
      // 작성자의 내부 ID는 내보내지 않고, 내 글인지 여부만 알려 줍니다.
      items: page.map((row) => ({
        id: row.id,
        nickname: row.nickname,
        body: row.body,
        createdAt: row.createdAt,
        edited: row.updatedAt !== null,
        mine: session !== null && session.userId === row.userId,
      })),
      nextCursor: rows.results.length > PAGE_SIZE && last ? `${last.createdAt}.${last.id}` : null,
    },
  });
}

async function createGuestbook(env, ctx, request, ip) {
  assertWritesOpen(env);
  const session = await requireUser(env, ctx, request, ip, { write: true });
  const body = await readJson(request);
  const text = readText(body, 'body', { min: 1, max: 300, multiline: true });
  await enforceLimits(
    env,
    ctx,
    [
      { key: `gb:${session.userId}`, limit: 3, window: 600 },
      { key: `gbday:${session.userId}`, limit: 10, window: 86400 },
    ],
    { ip, userId: session.userId },
  );
  await verifyTurnstile(env, ctx, request, body.turnstile, ip, session.userId);
  // IP 기준 상한은 봇 검사를 통과한 글만 셉니다(같은 IP를 쓰는 다른 사람의 몫을 한 사람이 채우지 못하게).
  await enforceLimits(env, ctx, [{ key: `gbip:${ip}`, limit: 200, window: 86400 }], { ip, userId: session.userId });
  const id = newId();
  const created = now();
  await env.DB.prepare('INSERT INTO guestbook (id, user_id, body, created_at) VALUES (?1, ?2, ?3, ?4)').bind(id, session.userId, text, created).run();
  return json(env, { ok: true, data: { id, createdAt: created } }, 201);
}

// 수정·삭제는 SQL 조건에 "내 글"을 넣어, 남의 글 ID를 알아도 바뀌지 않게 합니다.
async function updateGuestbook(env, ctx, request, ip, id) {
  assertWritesOpen(env);
  const session = await requireUser(env, ctx, request, ip, { write: true });
  const body = await readJson(request);
  const text = readText(body, 'body', { min: 1, max: 300, multiline: true });
  await enforceLimits(env, ctx, [{ key: `gbedit:${session.userId}`, limit: 20, window: 3600 }], { ip, userId: session.userId });
  const result = await env.DB.prepare('UPDATE guestbook SET body = ?1, updated_at = ?2 WHERE id = ?3 AND user_id = ?4 AND hidden_at IS NULL')
    .bind(text, now(), id, session.userId)
    .run();
  if (result.meta.changes !== 1) {
    logEvent(env, ctx, 'forbidden', { ip, userId: session.userId, detail: 'guestbook_edit' });
    throw notFound();
  }
  return json(env, { ok: true });
}

async function deleteGuestbook(env, ctx, request, ip, id) {
  const session = await requireUser(env, ctx, request, ip, { write: true });
  const result = await env.DB.prepare('DELETE FROM guestbook WHERE id = ?1 AND user_id = ?2').bind(id, session.userId).run();
  if (result.meta.changes !== 1) {
    logEvent(env, ctx, 'forbidden', { ip, userId: session.userId, detail: 'guestbook_delete' });
    throw notFound();
  }
  return json(env, { ok: true });
}

/* ---------- 편지 ---------- */

async function createLetter(env, ctx, request, ip) {
  assertWritesOpen(env);
  const session = await requireUser(env, ctx, request, ip, { write: true });
  const body = await readJson(request);
  const title = readText(body, 'title', { min: 1, max: 60 });
  const text = readText(body, 'body', { min: 1, max: 2000, multiline: true });
  const openAt = readOpenDate(body, 'openAt');
  await enforceLimits(
    env,
    ctx,
    [
      { key: `lt:${session.userId}`, limit: 3, window: 3600 },
      { key: `ltday:${session.userId}`, limit: 5, window: 86400 },
    ],
    { ip, userId: session.userId },
  );
  await verifyTurnstile(env, ctx, request, body.turnstile, ip, session.userId);
  await enforceLimits(env, ctx, [{ key: `ltip:${ip}`, limit: 100, window: 86400 }], { ip, userId: session.userId });
  const id = newId();
  const sealed = await encryptText(env, text, letterAad(id, session.userId, openAt));
  const created = now();
  await env.DB.prepare('INSERT INTO letters (id, user_id, title, body_enc, iv, key_version, open_at, created_at) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7)')
    .bind(id, session.userId, title, sealed.data, sealed.iv, openAt, created)
    .run();
  return json(env, { ok: true, data: { id, createdAt: created } }, 201);
}

// 보낸 사람에게는 목록(제목·보낸 날·개봉일)만 보여 줍니다. 본문은 다시 내보내지 않습니다.
async function listMyLetters(env, ctx, request, ip) {
  const session = await requireUser(env, ctx, request, ip, { write: false });
  const rows = await env.DB.prepare('SELECT id, title, created_at AS createdAt, open_at AS openAt FROM letters WHERE user_id = ?1 ORDER BY created_at DESC LIMIT 100')
    .bind(session.userId)
    .all();
  return json(env, { ok: true, data: { items: rows.results } });
}

/* ---------- 관리자 (Cloudflare Access + 토큰 검증) ---------- */

async function adminGuard(env, ctx, request, ip, write) {
  try {
    const admin = await requireAdmin(env, request);
    // 쓰기 요청은 이 사이트의 관리자 화면이 붙이는 헤더가 있어야 합니다(다른 사이트의 폼 전송 차단).
    if (write && request.headers.get('x-admin-request') !== '1') throw forbidden();
    return admin;
  } catch (error) {
    logEvent(env, ctx, 'admin_denied', { ip });
    throw error instanceof HttpError ? error : forbidden();
  }
}

const isSealed = (row) => row.openAt !== null && row.openAt > now();

// 암호문에 함께 묶는 값. 편지 ID·보낸 사람·개봉일 중 하나라도 DB에서 바뀌면 복호화가 실패합니다.
const letterAad = (id, userId, openAt) => `${id}:${userId}:${openAt ?? 0}`;

// 관리자가 보낸 사람을 구분하는 짧은 표식. 닉네임은 누구나 같은 이름으로 정할 수 있기 때문입니다.
const senderTag = (userId) => String(userId).slice(0, 6);

async function adminListLetters(env) {
  const rows = await env.DB.prepare(
    'SELECT l.id, l.title, l.created_at AS createdAt, l.open_at AS openAt, l.read_at AS readAt, u.nickname, substr(l.user_id, 1, 6) AS sender ' +
      'FROM letters l JOIN users u ON u.id = l.user_id ORDER BY l.created_at DESC LIMIT 500',
  ).all();
  return json(env, { ok: true, data: { items: rows.results.map((row) => ({ ...row, sealed: isSealed(row) })) } });
}

async function loadLetter(env, id) {
  const row = await env.DB.prepare(
    'SELECT l.id, l.user_id AS userId, l.title, l.body_enc AS bodyEnc, l.iv, l.created_at AS createdAt, l.open_at AS openAt, l.read_at AS readAt, u.nickname ' +
      'FROM letters l JOIN users u ON u.id = l.user_id WHERE l.id = ?1',
  )
    .bind(id)
    .first();
  if (!row) throw notFound();
  return row;
}

const letterView = async (env, row) => ({
  id: row.id,
  title: row.title,
  nickname: row.nickname,
  createdAt: row.createdAt,
  openAt: row.openAt,
  readAt: row.readAt,
  sender: senderTag(row.userId),
  body: await decryptText(env, row.iv, row.bodyEnc, letterAad(row.id, row.userId, row.openAt)),
});

// 개봉일 전의 편지는 관리자에게도 본문을 내보내지 않습니다.
async function adminReadLetter(env, id) {
  const row = await loadLetter(env, id);
  if (isSealed(row)) throw new HttpError(403, 'sealed');
  return json(env, { ok: true, data: await letterView(env, row) });
}

async function adminMarkRead(env, id) {
  const row = await loadLetter(env, id);
  if (isSealed(row)) throw new HttpError(403, 'sealed');
  await env.DB.prepare('UPDATE letters SET read_at = COALESCE(read_at, ?1) WHERE id = ?2').bind(now(), id).run();
  return json(env, { ok: true });
}

// 한 번에 40통씩 나눠 내보냅니다(무료 요금제의 요청당 CPU 한도 안에서 복호화하기 위해).
const EXPORT_PAGE = 40;

async function adminExportLetters(env, url) {
  const cursor = parseCursor(url.searchParams.get('cursor'));
  const rows = await env.DB.prepare(
    'SELECT l.id, l.user_id AS userId, l.title, l.body_enc AS bodyEnc, l.iv, l.created_at AS createdAt, l.open_at AS openAt, l.read_at AS readAt, u.nickname ' +
      'FROM letters l JOIN users u ON u.id = l.user_id ' +
      'WHERE (l.open_at IS NULL OR l.open_at <= ?1) AND (l.created_at > ?2 OR (l.created_at = ?2 AND l.id > ?3)) ' +
      'ORDER BY l.created_at ASC, l.id ASC LIMIT ?4',
  )
    .bind(now(), cursor ? cursor.at : -1, cursor ? cursor.id : '', EXPORT_PAGE + 1)
    .all();
  const page = rows.results.slice(0, EXPORT_PAGE);
  const items = [];
  for (const row of page) items.push(await letterView(env, row));
  const last = page[page.length - 1];
  return json(env, { ok: true, data: { items, nextCursor: rows.results.length > EXPORT_PAGE && last ? `${last.createdAt}.${last.id}` : null } });
}

async function adminListGuestbook(env) {
  const rows = await env.DB.prepare(
    'SELECT g.id, g.body, g.created_at AS createdAt, g.hidden_at AS hiddenAt, u.nickname, substr(g.user_id, 1, 6) AS sender FROM guestbook g JOIN users u ON u.id = g.user_id ORDER BY g.created_at DESC LIMIT 500',
  ).all();
  return json(env, { ok: true, data: { items: rows.results } });
}

async function adminHideGuestbook(env, request, id) {
  const body = await readJson(request);
  if (typeof body.hidden !== 'boolean') throw invalid();
  const result = await env.DB.prepare('UPDATE guestbook SET hidden_at = ?1 WHERE id = ?2').bind(body.hidden ? now() : null, id).run();
  if (result.meta.changes !== 1) throw notFound();
  return json(env, { ok: true });
}

async function adminDeleteGuestbook(env, id) {
  const result = await env.DB.prepare('DELETE FROM guestbook WHERE id = ?1').bind(id).run();
  if (result.meta.changes !== 1) throw notFound();
  return json(env, { ok: true });
}

async function handleAdminApi(env, ctx, request, ip, method, parts, url) {
  const write = method !== 'GET';
  await adminGuard(env, ctx, request, ip, write);
  const [section, id, action] = parts;
  if (id !== undefined && id !== 'export' && !isId(id)) throw notFound();

  if (section === 'letters') {
    if (method === 'GET' && id === undefined) return adminListLetters(env);
    if (method === 'GET' && id === 'export' && action === undefined) return adminExportLetters(env, url);
    if (method === 'GET' && action === undefined) return adminReadLetter(env, id);
    if (method === 'POST' && action === 'read') return adminMarkRead(env, id);
  }
  if (section === 'guestbook') {
    if (method === 'GET' && id === undefined) return adminListGuestbook(env);
    if (method === 'POST' && action === 'hide') return adminHideGuestbook(env, request, id);
    if (method === 'DELETE' && id !== undefined && action === undefined) return adminDeleteGuestbook(env, id);
  }
  throw notFound();
}

/* ---------- 라우터 ---------- */

async function handleApi(request, env, ctx, url) {
  const method = request.method;
  if (!['GET', 'POST', 'PATCH', 'DELETE'].includes(method)) throw new HttpError(405, 'method');
  // 비밀값이 없으면 약한 값으로 동작하지 않고 멈춥니다.
  if (typeof env.SESSION_SECRET !== 'string' || env.SESSION_SECRET.length < 32) throw closed();
  // 정해 둔 주소로 온 요청만 처리합니다(workers.dev 같은 다른 주소로는 API를 쓸 수 없음).
  if (url.origin !== env.APP_ORIGIN) throw notFound();
  const dev = !String(env.APP_ORIGIN).startsWith('https://');
  if (dev && request.headers.get('x-test-reset') === '1') {
    resetMemoryForTests();
    resetAccessCacheForTests();
  }
  const ip = await ipHash(env, request);
  if (method !== 'GET') assertSameOrigin(env, ctx, request, ip);

  const parts = url.pathname.slice('/api/'.length).split('/');
  if (parts.some((part) => part === '' || part.length > 64)) throw notFound();
  const [a, b, c] = parts;
  const route = `${method} ${parts.length}`;

  if (a === 'admin') return handleAdminApi(env, ctx, request, ip, method, parts.slice(1), url);

  if (a === 'config' && route === 'GET 1') {
    return json(env, {
      ok: true,
      data: {
        providers: enabledProviders(env),
        turnstileSiteKey: env.TURNSTILE_SITE_KEY || null,
        writesEnabled: env.WRITES_ENABLED === 'true',
      },
    });
  }

  if (a === 'me' && parts.length === 1) {
    if (method === 'GET') return getMe(env, request);
    if (method === 'PATCH') return patchMe(env, ctx, request, ip);
    if (method === 'DELETE') return deleteMe(env, ctx, request, ip);
  }

  if (a === 'auth') {
    if (b === 'logout' && route === 'POST 2') return logout(env, ctx, request, ip);
    if ((b === 'kakao' || b === 'google') && route === 'GET 3') {
      if (c === 'start') return startLogin(env, ctx, request, url, b);
      if (c === 'callback') return finishLogin(env, ctx, request, url, b);
    }
  }

  if (a === 'guestbook') {
    if (route === 'GET 1') return listGuestbook(env, request, url);
    if (route === 'POST 1') return createGuestbook(env, ctx, request, ip);
    if (parts.length === 2 && isId(b)) {
      if (method === 'PATCH') return updateGuestbook(env, ctx, request, ip, b);
      if (method === 'DELETE') return deleteGuestbook(env, ctx, request, ip, b);
    }
  }

  if (a === 'letters') {
    if (route === 'POST 1') return createLetter(env, ctx, request, ip);
    if (b === 'mine' && route === 'GET 2') return listMyLetters(env, ctx, request, ip);
  }

  throw notFound();
}

// 관리자 화면 파일. Access를 통과한 토큰이 있을 때만 내보냅니다.
async function handleAdminPage(request, env, ctx, url) {
  if (request.method !== 'GET' && request.method !== 'HEAD') throw new HttpError(405, 'method');
  if (typeof env.SESSION_SECRET !== 'string' || env.SESSION_SECRET.length < 32) throw closed();
  if (url.origin !== env.APP_ORIGIN) throw notFound();
  const ip = await ipHash(env, request);
  await adminGuard(env, ctx, request, ip, false);
  const response = await env.ASSETS.fetch(request);
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(securityHeaders(env))) headers.set(name, value);
  headers.set('Cache-Control', 'no-store');
  return new Response(response.body, { status: response.status, headers });
}

export default {
  async fetch(request, env, ctx) {
    try {
      const url = new URL(request.url);
      if (url.pathname.startsWith('/api/')) return await handleApi(request, env, ctx, url);
      if (url.pathname === '/admin' || url.pathname.startsWith('/admin/')) return await handleAdminPage(request, env, ctx, url);
      return await env.ASSETS.fetch(request);
    } catch (error) {
      // 내부 오류의 내용은 로그에만 남기고, 응답에는 짧은 코드만 넣습니다.
      if (!(error instanceof HttpError)) console.error(JSON.stringify({ unhandled: String(error?.message ?? error).slice(0, 300) }));
      return errorResponse(env, error);
    }
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(cleanup(env));
  },
};
