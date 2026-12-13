// wonnyoi.com Worker: /api/* 와 /admin 을 처리합니다. 나머지 정적 파일은 Cloudflare가 직접 내보냅니다.
import { requireAdmin, resetAccessCacheForTests } from './access.js';
import { HttpError, closed, forbidden, invalid, notFound, rateLimited, unauthorized } from './errors.js';
import { LINK_FRESH, enabledProviders, finishLogin, startLogin } from './oauth.js';
import { accountDeletion, allowMemory, cleanup, clearSessionCookie, csrfFor, destroyAllSessions, enforceLimits, getSession, logEvent, resetMemoryForTests } from './store.js';
import { kakaoWebhook, resetWebhookKeysForTests } from './webhook.js';
import { clientIp, decryptText, encryptText, errorResponse, ipHash, ipWideHash, isId, isReservedName, json, newId, now, readJson, readNickname, readOpenDate, readText, safeEqual, securityHeaders, sha256Hex } from './util.js';

const PAGE_SIZE = 20;
const ADMIN_PAGE_SIZE = 50;
// 한 글이 화면을 차지할 수 있는 줄 수.
const GUESTBOOK_LINES = 15;
const LETTER_LINES = 100;
// 주인 계정이 사이트 안에서 받은 편지를 볼 수 있는 시간: 로그인한 뒤 1시간.
// 세션은 30일 가지만, 편지는 방금 로그인한 세션에서만 열립니다. 지나면 다시 로그인하면 됩니다.
// 막는 것: 이 사이트의 세션만 남아 있는 경우(오래전에 빼낸 세션 쿠키, 카카오·구글에서는 로그아웃했지만
//          이 사이트에는 로그인이 남은 브라우저).
// 막지 못하는 것: 그 브라우저에 카카오·구글 로그인까지 남아 있는 경우. 다시 로그인이 비밀번호 없이 끝나므로
//          편지가 열립니다(그 사람은 이미 그 카카오·구글 계정을 쓸 수 있는 상태입니다).
const INBOX_FRESH = 3600;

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

// 모든 /api, /admin 요청에 거는 IP 기준 제한. 메모리에서만 세므로 DB를 쓰지 않습니다.
// 넘으면 DB를 읽기도 전에 거부해서, 읽기 요청을 퍼붓는 것으로 DB를 지치게 하지 못하게 합니다.
//
// 다른 사이트가 방문자의 브라우저를 시켜 보낸 요청(이미지·프레임·fetch)은 이 횟수에 넣지 않고 바로 거부합니다.
// 그런 요청까지 세면, 아무 페이지나 열어 둔 방문자의 한도를 그 페이지가 대신 채워 방문자를 잠글 수 있습니다.
// 다른 사이트에서 "페이지 이동"으로 들어오는 것은 두 군데만 받습니다: 로그인 서비스가 돌려보내는 콜백과,
// Cloudflare Access가 돌려보내는 관리자 화면. 이것도 따로 셉니다.
function throttle(env, ctx, request, url, ip, wide) {
  const site = request.headers.get('sec-fetch-site');
  if (site !== null && site !== 'same-origin' && site !== 'none') {
    const navigation = request.method === 'GET' && request.headers.get('sec-fetch-mode') === 'navigate' && request.headers.get('sec-fetch-dest') === 'document';
    const landing = /^\/api\/auth\/(kakao|google)\/callback$/.test(url.pathname) || url.pathname === '/admin' || url.pathname.startsWith('/admin/');
    if (!navigation || !landing) {
      // 다른 사이트에서 온 쓰기 시도는 기록합니다(기록은 종류별 상한이 있습니다).
      if (request.method !== 'GET' && request.method !== 'HEAD') logEvent(env, ctx, 'csrf_rejected', { ip, detail: 'cross_site' });
      throw forbidden();
    }
    if (!allowMemory([{ key: `xnav:${ip}`, limit: 60, window: 60 }])) throw rateLimited();
    return [];
  }
  const rules = [];
  // 넓은 대역(/48) 규칙을 먼저 봅니다. 막힌 대역은 주소를 바꿔도 새 칸을 만들지 못합니다.
  if (wide) rules.push({ key: `apiw:${wide}`, limit: 1500, window: 60 });
  rules.push({ key: `api:${ip}`, limit: 150, window: 60 }, { key: `apih:${ip}`, limit: 1500, window: 3600 });
  if (!allowMemory(rules)) throw rateLimited();
  // 센 규칙을 돌려줍니다. 카카오 웹훅은 서명이 확인된 알림의 횟수를 돌려놓을 때 씁니다.
  return rules;
}

// 봇 검사를 부르는 횟수 자체에 두는 제한(메모리). 봇 검사에 실패한 시도는 글 수 한도에는 들어가지 않습니다.
function limitAttempts(env, ctx, name, session, ip) {
  if (allowMemory([{ key: `${name}:${session.userId}`, limit: 10, window: 600 }], { byAccount: true })) return;
  logEvent(env, ctx, 'rate_limited', { ip, userId: session.userId, detail: name });
  throw rateLimited();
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

// 만든 순서대로(같은 초에 만들어졌어도 먼저 넣은 것이 앞). 첫 줄이 처음 가입한 방식입니다.
const listIdentities = async (env, userId) =>
  (await env.DB.prepare('SELECT id, provider, created_at AS linkedAt FROM identities WHERE user_id = ?1 ORDER BY created_at, rowid').bind(userId).all()).results;

async function getMe(env, request) {
  const session = await getSession(env, request);
  if (!session) return json(env, { ok: true, data: { user: null } });
  const rows = await listIdentities(env, session.userId);
  return json(env, {
    ok: true,
    data: {
      user: {
        nickname: session.nickname,
        // 주인 계정인지(받은 편지함 메뉴를 보여 줄지 정하는 데만 씁니다. 편지를 내줄지는 서버가 요청마다 다시 확인합니다).
        owner: session.isOwner,
        providers: rows.map((row) => row.provider),
        // 처음 가입한 방식(첫 줄)은 해제할 수 없습니다.
        linked: rows.map((row, index) => ({ provider: row.provider, linkedAt: row.linkedAt, removable: index > 0 })),
      },
      csrf: await csrfFor(env, session.token),
    },
  });
}

async function patchMe(env, ctx, request, ip) {
  assertWritesOpen(env);
  const session = await requireUser(env, ctx, request, ip, { write: true });
  const body = await readJson(request);
  const nickname = readNickname(body, 'nickname', { owner: session.isOwner });
  await enforceLimits(env, ctx, [{ key: `nick:${session.userId}`, limit: 5, window: 3600 }], { ip, userId: session.userId });
  await env.DB.prepare('UPDATE users SET nickname = ?1 WHERE id = ?2').bind(nickname, session.userId).run();
  return json(env, { ok: true, data: { nickname } });
}

// 계정 삭제: 내가 쓴 글·편지·로그인 방식·세션을 한 번에 지웁니다(되돌릴 수 없음).
// 로그인한 지 10분 안의 세션에서만 됩니다. 로그인해 둔 브라우저를 다른 사이트가 조종해
// (작은 창으로 계정 화면을 띄우고 키를 연타하게 하는 식) 계정을 지우는 것을 막는 마지막 겹입니다.
async function deleteMe(env, ctx, request, ip) {
  const session = await requireUser(env, ctx, request, ip, { write: true });
  if (now() - session.createdAt > LINK_FRESH) throw new HttpError(403, 'relogin');
  await env.DB.batch(accountDeletion(env, session.userId));
  logEvent(env, ctx, 'account_deleted', { ip });
  return json(env, { ok: true }, 200, [['Set-Cookie', clearSessionCookie(env)]]);
}

// 연결한 로그인 방식 해제. 처음 가입한 방식은 해제할 수 없습니다.
// (누가 내 세션을 잠깐 빌려 자기 로그인을 연결해 두었더라도, 그 사람은 내 원래 로그인을 떼어 낼 수 없고
//  나는 그 연결을 떼어 낼 수 있게 하기 위해서입니다.)
// 해제도 연결처럼 방금 로그인한 세션에서만 됩니다(오래전에 훔친 세션으로 남의 로그인을 떼지 못하게).
async function unlinkIdentity(env, ctx, request, ip, provider) {
  const session = await requireUser(env, ctx, request, ip, { write: true });
  if (now() - session.createdAt > LINK_FRESH) throw new HttpError(403, 'relogin');
  const rows = await listIdentities(env, session.userId);
  const index = rows.findIndex((row) => row.provider === provider);
  if (index < 0) throw notFound();
  if (index === 0) throw new HttpError(409, 'first_identity');
  // 한 묶음으로 처리합니다: 방식을 떼고, 다른 기기를 모두 끊고, 하루 동안 새 연결을 막습니다.
  // (나눠서 하면 그 틈에 끝난 로그인의 세션이 살아남을 수 있습니다.)
  await env.DB.batch([
    env.DB.prepare('DELETE FROM identities WHERE id = ?1 AND user_id = ?2').bind(rows[index].id, session.userId),
    env.DB.prepare('DELETE FROM sessions WHERE user_id = ?1 AND id_hash != ?2').bind(session.userId, await sha256Hex(session.token)),
    env.DB.prepare('UPDATE users SET relink_after = ?1 WHERE id = ?2').bind(now() + 86400, session.userId),
  ]);
  logEvent(env, ctx, 'identity_unlinked', { ip, userId: session.userId, detail: provider });
  return json(env, { ok: true });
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

// 최신순 목록의 다음 쪽 위치.
const olderThan = (cursor) => [cursor ? cursor.at : 99999999999, cursor ? cursor.id : '~'];
const nextCursorOf = (rows, size) => {
  const last = rows[size - 1];
  return rows.length > size && last ? `${last.createdAt}.${last.id}` : null;
};

async function listGuestbook(env, request, url) {
  const cursor = parseCursor(url.searchParams.get('cursor'));
  const session = await getSession(env, request);
  const rows = await env.DB.prepare(
    'SELECT g.id, g.body, g.created_at AS createdAt, g.updated_at AS updatedAt, g.user_id AS userId, u.nickname, u.mark, u.is_owner AS isOwner ' +
      'FROM guestbook g JOIN users u ON u.id = g.user_id ' +
      'WHERE g.hidden_at IS NULL AND (g.created_at < ?1 OR (g.created_at = ?1 AND g.id < ?2)) ' +
      'ORDER BY g.created_at DESC, g.id DESC LIMIT ?3',
  )
    .bind(...olderThan(cursor), PAGE_SIZE + 1)
    .all();
  return json(env, {
    ok: true,
    data: {
      // 작성자의 내부 ID는 내보내지 않습니다. 내 글인지, 사이트 주인의 글인지, 계정마다 고정된 짧은 표식만 알려 줍니다.
      items: rows.results.slice(0, PAGE_SIZE).map((row) => ({
        id: row.id,
        nickname: row.nickname,
        mark: row.mark,
        owner: row.isOwner === 1,
        body: row.body,
        createdAt: row.createdAt,
        edited: row.updatedAt !== null,
        mine: session !== null && session.userId === row.userId,
      })),
      nextCursor: nextCursorOf(rows.results, PAGE_SIZE),
    },
  });
}

async function createGuestbook(env, ctx, request, ip) {
  assertWritesOpen(env);
  const session = await requireUser(env, ctx, request, ip, { write: true });
  const body = await readJson(request);
  const text = readText(body, 'body', { min: 1, max: 300, multiline: true, maxLines: GUESTBOOK_LINES });
  limitAttempts(env, ctx, 'gbtry', session, ip);
  await verifyTurnstile(env, ctx, request, body.turnstile, ip, session.userId);
  // 글 수 한도는 봇 검사를 통과한 글만 셉니다. IP 기준 상한은 같은 IP를 쓰는 여러 계정을 합쳐 셉니다.
  await enforceLimits(
    env,
    ctx,
    [
      { key: `gb:${session.userId}`, limit: 3, window: 600 },
      { key: `gbday:${session.userId}`, limit: 10, window: 86400 },
      { key: `gbip:${ip}`, limit: 200, window: 86400 },
    ],
    { ip, userId: session.userId },
  );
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
  const text = readText(body, 'body', { min: 1, max: 300, multiline: true, maxLines: GUESTBOOK_LINES });
  await enforceLimits(env, ctx, [{ key: `gbedit:${session.userId}`, limit: 10, window: 3600 }], { ip, userId: session.userId });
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
  const text = readText(body, 'body', { min: 1, max: 2000, multiline: true, maxLines: LETTER_LINES });
  const openAt = readOpenDate(body, 'openAt');
  limitAttempts(env, ctx, 'lttry', session, ip);
  await verifyTurnstile(env, ctx, request, body.turnstile, ip, session.userId);
  await enforceLimits(
    env,
    ctx,
    [
      { key: `lt:${session.userId}`, limit: 3, window: 3600 },
      { key: `ltday:${session.userId}`, limit: 5, window: 86400 },
      { key: `ltip:${ip}`, limit: 100, window: 86400 },
    ],
    { ip, userId: session.userId },
  );
  const id = newId();
  const sealed = await encryptText(env, text, letterAad(id, session.userId, openAt));
  const created = now();
  // 보낸 시점의 닉네임을 함께 남깁니다. 나중에 닉네임을 바꿔도 받은 편지의 이름은 그대로입니다.
  await env.DB.prepare(
    'INSERT INTO letters (id, user_id, title, body_enc, iv, key_version, open_at, created_at, sender_name) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, ?8)',
  )
    .bind(id, session.userId, title, sealed.data, sealed.iv, openAt, created, session.nickname)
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

// 관리자에게 보여 주는 보낸 사람: 보낼 때의 닉네임(senderName), 지금 닉네임(nickname),
// 계정마다 고정된 표식(sender). 닉네임은 누구나 같은 이름으로 정할 수 있어서 표식으로 구분합니다.
const adminListLetters = async (env, url) => json(env, { ok: true, data: await listLetters(env, url) });

async function listLetters(env, url) {
  const cursor = parseCursor(url.searchParams.get('cursor'));
  const rows = await env.DB.prepare(
    'SELECT l.id, l.title, l.created_at AS createdAt, l.open_at AS openAt, l.read_at AS readAt, ' +
      'coalesce(l.sender_name, u.nickname) AS senderName, u.nickname, u.mark AS sender ' +
      'FROM letters l JOIN users u ON u.id = l.user_id ' +
      'WHERE (l.created_at < ?1 OR (l.created_at = ?1 AND l.id < ?2)) ' +
      'ORDER BY l.created_at DESC, l.id DESC LIMIT ?3',
  )
    .bind(...olderThan(cursor), ADMIN_PAGE_SIZE + 1)
    .all();
  return {
    items: rows.results.slice(0, ADMIN_PAGE_SIZE).map((row) => ({ ...row, sealed: isSealed(row) })),
    nextCursor: nextCursorOf(rows.results, ADMIN_PAGE_SIZE),
  };
}

async function loadLetter(env, id) {
  const row = await env.DB.prepare(
    'SELECT l.id, l.user_id AS userId, l.title, l.body_enc AS bodyEnc, l.iv, l.created_at AS createdAt, l.open_at AS openAt, l.read_at AS readAt, ' +
      'coalesce(l.sender_name, u.nickname) AS senderName, u.nickname, u.mark AS sender ' +
      'FROM letters l JOIN users u ON u.id = l.user_id WHERE l.id = ?1',
  )
    .bind(id)
    .first();
  if (!row) throw notFound();
  return row;
}

// 본문을 풉니다. 풀 수 없으면(키가 다르거나 DB의 내용이 바뀜) body가 null입니다.
async function letterView(env, row) {
  let body = null;
  try {
    body = await decryptText(env, row.iv, row.bodyEnc, letterAad(row.id, row.userId, row.openAt));
  } catch {
    console.error(JSON.stringify({ letter_unreadable: row.id }));
  }
  return {
    id: row.id,
    title: row.title,
    senderName: row.senderName,
    nickname: row.nickname,
    sender: row.sender,
    createdAt: row.createdAt,
    openAt: row.openAt,
    readAt: row.readAt,
    body,
  };
}

const unreadable = () => new HttpError(422, 'unreadable');

// 개봉일 전의 편지는 관리자에게도 본문을 내보내지 않습니다.
async function adminReadLetter(env, id) {
  const row = await loadLetter(env, id);
  if (isSealed(row)) throw new HttpError(403, 'sealed');
  const view = await letterView(env, row);
  if (view.body === null) throw unreadable();
  return json(env, { ok: true, data: view });
}

async function adminMarkRead(env, id) {
  const row = await loadLetter(env, id);
  if (isSealed(row)) throw new HttpError(403, 'sealed');
  // 읽을 수 없는 편지를 읽은 것으로 표시하지 않습니다.
  if ((await letterView(env, row)).body === null) throw unreadable();
  await env.DB.prepare('UPDATE letters SET read_at = COALESCE(read_at, ?1) WHERE id = ?2').bind(now(), id).run();
  return json(env, { ok: true });
}

// 한 번에 40통씩 나눠 내보냅니다(무료 요금제의 요청당 CPU 한도 안에서 복호화하기 위해).
const EXPORT_PAGE = 40;

async function adminExportLetters(env, url) {
  const cursor = parseCursor(url.searchParams.get('cursor'));
  const rows = await env.DB.prepare(
    'SELECT l.id, l.user_id AS userId, l.title, l.body_enc AS bodyEnc, l.iv, l.created_at AS createdAt, l.open_at AS openAt, l.read_at AS readAt, ' +
      'coalesce(l.sender_name, u.nickname) AS senderName, u.nickname, u.mark AS sender ' +
      'FROM letters l JOIN users u ON u.id = l.user_id ' +
      'WHERE (l.open_at IS NULL OR l.open_at <= ?1) AND (l.created_at > ?2 OR (l.created_at = ?2 AND l.id > ?3)) ' +
      'ORDER BY l.created_at ASC, l.id ASC LIMIT ?4',
  )
    .bind(now(), cursor ? cursor.at : -1, cursor ? cursor.id : '', EXPORT_PAGE + 1)
    .all();
  const page = rows.results.slice(0, EXPORT_PAGE);
  // 풀 수 없는 편지가 섞여 있어도 나머지는 내보냅니다. 그 편지는 body가 null로 나갑니다.
  const items = [];
  for (const row of page) items.push(await letterView(env, row));
  return json(env, { ok: true, data: { items, nextCursor: nextCursorOf(rows.results, EXPORT_PAGE) } });
}

async function adminListGuestbook(env, url) {
  const cursor = parseCursor(url.searchParams.get('cursor'));
  const rows = await env.DB.prepare(
    'SELECT g.id, g.body, g.created_at AS createdAt, g.hidden_at AS hiddenAt, u.nickname, u.mark AS sender ' +
      'FROM guestbook g JOIN users u ON u.id = g.user_id ' +
      'WHERE (g.created_at < ?1 OR (g.created_at = ?1 AND g.id < ?2)) ' +
      'ORDER BY g.created_at DESC, g.id DESC LIMIT ?3',
  )
    .bind(...olderThan(cursor), ADMIN_PAGE_SIZE + 1)
    .all();
  return json(env, { ok: true, data: { items: rows.results.slice(0, ADMIN_PAGE_SIZE), nextCursor: nextCursorOf(rows.results, ADMIN_PAGE_SIZE) } });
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

// 사이트 주인 계정. 방명록에서 주인의 글에만 배지가 붙고, 주인과 헷갈리는 닉네임은 주인만 쓸 수 있습니다.
async function adminGetOwner(env) {
  const row = await env.DB.prepare('SELECT nickname, mark FROM users WHERE is_owner = 1 LIMIT 1').first();
  return json(env, { ok: true, data: { owner: row ? { nickname: row.nickname, mark: row.mark } : null } });
}

// 관리자 화면을 연 브라우저가 방명록에도 로그인돼 있으면, 그 계정을 주인으로 표시합니다.
async function adminSetOwner(env, ctx, request, ip) {
  const session = await getSession(env, request);
  if (!session) throw new HttpError(409, 'login_first');
  // 주인 표시를 다른 계정으로 옮기면, 전에 주인이던 계정이 주인만 쓸 수 있는 이름을 그대로 갖고 있지 않게 기본 이름으로 돌립니다.
  const former = (await env.DB.prepare('SELECT id, nickname FROM users WHERE is_owner = 1 AND id != ?1').bind(session.userId).all()).results;
  await env.DB.batch([
    ...former.map((row) => env.DB.prepare('UPDATE users SET is_owner = 0, nickname = ?1 WHERE id = ?2').bind(isReservedName(row.nickname) ? '방문자' : row.nickname, row.id)),
    env.DB.prepare('UPDATE users SET is_owner = 1 WHERE id = ?1').bind(session.userId),
  ]);
  logEvent(env, ctx, 'owner_set', { ip, userId: session.userId });
  return json(env, { ok: true, data: { owner: { nickname: session.nickname } } });
}

/* ---------- 주인 계정의 받은 편지함 (사이트 로그인으로 읽기) ---------- */

// 주인으로 표시된 계정으로, 방금(1시간 안에) 로그인한 세션에서만 통과합니다.
// 관리자 화면(/admin)과 달리 숨김·삭제·내보내기·주인 지정은 할 수 없고, 편지를 읽는 것만 됩니다.
async function requireOwner(env, ctx, request, ip, { write }) {
  const session = await requireUser(env, ctx, request, ip, { write });
  if (!session.isOwner) {
    logEvent(env, ctx, 'forbidden', { ip, userId: session.userId, detail: 'inbox' });
    throw forbidden();
  }
  if (now() - session.createdAt > INBOX_FRESH) throw new HttpError(403, 'inbox_relogin');
  return session;
}

async function handleInbox(env, ctx, request, ip, method, parts, url) {
  // 끄는 스위치: "true"가 아니면 이 길 자체가 없는 것처럼 답합니다(편지는 /admin에서만 읽게 됨).
  if (env.OWNER_INBOX_ENABLED !== 'true') throw notFound();
  const [id, action] = parts;
  if (parts.length > 2 || (id !== undefined && !isId(id))) throw notFound();
  const reading = method === 'GET' && action === undefined;
  const marking = method === 'POST' && id !== undefined && action === 'read';
  if (!reading && !marking) throw notFound();
  const session = await requireOwner(env, ctx, request, ip, { write: marking });
  if (marking) return adminMarkRead(env, id);
  // 개봉일 전의 편지는 여기서도 제목만 나가고 본문은 나가지 않습니다(adminReadLetter가 막음).
  if (id !== undefined) return adminReadLetter(env, id);
  // freshFor: 이 세션으로 편지함이 열려 있는 남은 시간(초). 화면은 이 시간이 지나면 띄워 둔 편지를 스스로 비웁니다.
  const freshFor = Math.max(0, INBOX_FRESH - (now() - session.createdAt));
  return json(env, { ok: true, data: { ...(await listLetters(env, url)), freshFor } });
}

async function handleAdminApi(env, ctx, request, ip, method, parts, url) {
  const write = method !== 'GET';
  await adminGuard(env, ctx, request, ip, write);
  const [section, id, action] = parts;
  if (id !== undefined && id !== 'export' && !isId(id)) throw notFound();

  if (section === 'letters') {
    if (method === 'GET' && id === undefined) return adminListLetters(env, url);
    if (method === 'GET' && id === 'export' && action === undefined) return adminExportLetters(env, url);
    if (method === 'GET' && action === undefined) return adminReadLetter(env, id);
    if (method === 'POST' && action === 'read') return adminMarkRead(env, id);
  }
  if (section === 'guestbook') {
    if (method === 'GET' && id === undefined) return adminListGuestbook(env, url);
    if (method === 'POST' && action === 'hide') return adminHideGuestbook(env, request, id);
    if (method === 'DELETE' && id !== undefined && action === undefined) return adminDeleteGuestbook(env, id);
  }
  if (section === 'owner' && id === undefined) {
    if (method === 'GET') return adminGetOwner(env);
    if (method === 'POST') return adminSetOwner(env, ctx, request, ip);
  }
  throw notFound();
}

/* ---------- 라우터 ---------- */

// 요청을 받을 수 있는 상태인지 확인하고, 접속 주소의 해시를 돌려줍니다.
async function admit(request, env, ctx, url) {
  // 비밀값이 없으면 약한 값으로 동작하지 않고 멈춥니다.
  if (typeof env.SESSION_SECRET !== 'string' || env.SESSION_SECRET.length < 32) throw closed();
  // 정해 둔 주소로 온 요청만 처리합니다(workers.dev 같은 다른 주소로는 API를 쓸 수 없음).
  if (url.origin !== env.APP_ORIGIN) throw notFound();
  const dev = !String(env.APP_ORIGIN).startsWith('https://');
  if (dev && request.headers.get('x-test-reset') === '1') {
    resetMemoryForTests();
    resetAccessCacheForTests();
    resetWebhookKeysForTests();
  }
  const ip = await ipHash(env, request);
  const wide = await ipWideHash(env, request);
  const charged = throttle(env, ctx, request, url, ip, wide);
  return { ip, wide, charged };
}

async function handleApi(request, env, ctx, url) {
  const method = request.method;
  if (!['GET', 'POST', 'PATCH', 'DELETE'].includes(method)) throw new HttpError(405, 'method');
  const { ip, wide, charged } = await admit(request, env, ctx, url);
  // 카카오 서버가 보내는 알림. 브라우저가 보낸 요청이 아니므로 아래의 "같은 사이트" 확인 대신 카카오의 서명을 확인합니다.
  if (method === 'POST' && url.pathname === '/api/webhooks/kakao') return kakaoWebhook(env, ctx, request, ip, wide, charged);
  if (method !== 'GET') assertSameOrigin(env, ctx, request, ip);

  const parts = url.pathname.slice('/api/'.length).split('/');
  if (parts.some((part) => part === '' || part.length > 64)) throw notFound();
  const [a, b, c] = parts;
  const route = `${method} ${parts.length}`;

  if (a === 'admin') return handleAdminApi(env, ctx, request, ip, method, parts.slice(1), url);
  if (a === 'inbox') return handleInbox(env, ctx, request, ip, method, parts.slice(1), url);

  if (a === 'config' && route === 'GET 1') {
    return json(env, {
      ok: true,
      data: {
        providers: env.LOGINS_ENABLED === 'true' ? enabledProviders(env) : [],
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
  if (a === 'me' && b === 'identities' && route === 'DELETE 3' && (c === 'kakao' || c === 'google')) return unlinkIdentity(env, ctx, request, ip, c);

  if (a === 'auth') {
    if (b === 'logout' && route === 'POST 2') return logout(env, ctx, request, ip);
    if ((b === 'kakao' || b === 'google') && route === 'GET 3') {
      if (c === 'start') return startLogin(env, ctx, request, url, b, ip, wide);
      if (c === 'callback') return finishLogin(env, ctx, request, url, b, ip, wide);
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
  const { ip } = await admit(request, env, ctx, url);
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
