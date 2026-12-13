// 서버 없이 돌리는 모의 공격 테스트. 사용: node tests/offline-attack.mjs  (Node 22.13 이상)
// Worker 코드(src/index.js)를 그대로 불러와, 메모리 안의 SQLite와 가짜 로그인 서비스에 연결해 실행합니다.
// 떠 있는 개발 서버로는 확인할 수 없는 것을 봅니다:
//  - 실서비스 설정(APP_ORIGIN이 https)일 때의 동작
//  - 긴급 차단 스위치(LOGINS_ENABLED, WRITES_ENABLED, SIGNUPS_ENABLED)
//  - 시간이 흘러야 드러나는 것(하루 기록 상한, 시간 칸 경계, 정리 작업)
//  - 요청이 DB에 쓴 행 수
// 바깥으로 나가는 요청은 없습니다(fetch를 가짜로 바꿔 둡니다).
import { createHash, createHmac, createSign, generateKeyPairSync, randomBytes } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import worker from '../src/index.js';

let failed = 0;
let passed = 0;
const check = (name, ok, detail = '') => {
  if (ok) passed += 1;
  else failed += 1;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || detail === '' ? '' : `  -- ${String(detail).slice(0, 300)}`}`);
};

// Worker가 남기는 보안 기록 로그는 이 테스트의 출력에서 뺍니다.
console.log = ((original) => (...args) => {
  if (typeof args[0] === 'string' && args[0].startsWith('{"security_event"')) return;
  original(...args);
})(console.log.bind(console));

/* ---------- 가짜 시계 ---------- */

// 시계를 다음 날 03:00(UTC)으로 맞춰 두고, 필요할 때 앞으로 돌립니다(테스트 도중 날짜가 바뀌지 않게).
const realNow = Date.now.bind(Date);
let clockOffset = (Math.floor(realNow() / 86400000) + 1) * 86400000 + 3 * 3600000 - realNow();
Date.now = () => realNow() + clockOffset;
const now = () => Math.floor(Date.now() / 1000);
const advance = (seconds) => {
  clockOffset += seconds * 1000;
};

/* ---------- 메모리 DB (D1 흉내) ---------- */

function makeDb() {
  const db = new DatabaseSync(':memory:');
  db.exec('PRAGMA foreign_keys = ON');
  for (const file of readdirSync('migrations').sort()) db.exec(readFileSync(`migrations/${file}`, 'utf8'));
  let rowsWritten = 0;
  let statements = 0;
  const exec = (sqlText, args) => {
    statements += 1;
    const statement = db.prepare(sqlText);
    const isSelect = /^\s*(SELECT|WITH)/i.test(sqlText);
    if (isSelect || /RETURNING/i.test(sqlText)) {
      const results = statement.all(...args);
      const changes = isSelect ? 0 : results.length;
      rowsWritten += changes;
      return { results, meta: { changes } };
    }
    const info = statement.run(...args);
    rowsWritten += Number(info.changes);
    return { results: [], meta: { changes: Number(info.changes) } };
  };
  const prepared = (sqlText, args = []) => ({
    bind: (...next) => prepared(sqlText, next),
    first: async () => exec(sqlText, args).results[0] ?? null,
    all: async () => exec(sqlText, args),
    run: async () => exec(sqlText, args),
    execNow: () => exec(sqlText, args),
  });
  const DB = {
    prepare: (sqlText) => prepared(sqlText),
    async batch(list) {
      db.exec('BEGIN');
      try {
        const out = list.map((item) => item.execNow());
        db.exec('COMMIT');
        return out;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    },
  };
  return { db, DB, rowsWritten: () => rowsWritten, statements: () => statements };
}

/* ---------- 카카오 웹훅용 서명 도구 ---------- */

// 카카오인 척하는 키(hookKeys)와, 공격자가 직접 만든 키(strangerKeys). 실행할 때마다 새로 만듭니다.
const hookKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const nextHookKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const strangerKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const hookJwk = { ...hookKeys.publicKey.export({ format: 'jwk' }), kid: 'hook-1', use: 'sig', alg: 'RS256' };
const nextHookJwk = { ...nextHookKeys.publicKey.export({ format: 'jwk' }), kid: 'hook-2', use: 'sig', alg: 'RS256' };
const UNLINKED = 'https://schemas.openid.net/secevent/oauth/event-type/user-unlinked';
const TOKENS_REVOKED = 'https://schemas.openid.net/secevent/oauth/event-type/tokens-revoked';
const part = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
const subjectOf = (uid) => ({ subject_type: 'iss-sub', iss: 'https://kauth.kakao.com', sub: String(uid) });

// 카카오가 보내는 "연결 해제" 토큰(SET)을 만듭니다. signature를 주면 서명하지 않고 그 글자를 붙입니다.
function mintSet(uid, { key = hookKeys.privateKey, header = {}, claims = {}, at = Math.floor(Date.now() / 1000), signature } = {}) {
  const head = part({ alg: 'RS256', typ: 'secevent+jwt', kid: 'hook-1', ...header });
  const body = part({
    iss: 'https://kauth.kakao.com',
    aud: 'offline-kakao',
    sub: String(uid),
    iat: at,
    toe: at,
    jti: randomBytes(8).toString('hex'),
    events: { [UNLINKED]: { subject: subjectOf(uid), reason: 'UNLINK_FROM_APPS' } },
    ...claims,
  });
  if (signature !== undefined) return `${head}.${body}.${signature}`;
  const signer = createSign('RSA-SHA256');
  signer.update(`${head}.${body}`);
  return `${head}.${body}.${signer.sign(key).toString('base64url')}`;
}

/* ---------- Worker 한 벌 ---------- */

function makeApp(overrides = {}) {
  const { db, DB, rowsWritten, statements } = makeDb();
  const env = {
    APP_ORIGIN: 'https://wonnyoi.com',
    WRITES_ENABLED: 'true',
    SIGNUPS_ENABLED: 'true',
    LOGINS_ENABLED: 'true',
    OWNER_INBOX_ENABLED: 'true',
    GOOGLE_SCOPE: 'openid',
    SESSION_SECRET: randomBytes(32).toString('hex'),
    LETTER_KEY: randomBytes(32).toString('base64url'),
    // 가짜 값은 실행할 때마다 새로 만듭니다(소스에 비밀값처럼 보이는 글자를 적지 않기 위해).
    KAKAO_CLIENT_ID: 'offline-kakao',
    KAKAO_CLIENT_SECRET: randomBytes(12).toString('hex'),
    GOOGLE_CLIENT_ID: 'offline-google',
    GOOGLE_CLIENT_SECRET: randomBytes(12).toString('hex'),
    TURNSTILE_SITE_KEY: 'x',
    TURNSTILE_SECRET: randomBytes(12).toString('hex'),
    ACCESS_TEAM_DOMAIN: '',
    ACCESS_AUD: '',
    ADMIN_EMAIL: '',
    DB,
    ASSETS: { fetch: async () => new Response('asset', { status: 200 }) },
    ...overrides,
  };
  // jwksHangUp: 공개키를 받아 오게 만든 요청을 보낸 쪽이 곧바로 끊은 상황을 흉내 냅니다.
  const provider = { kakaoUser: { id: 1, nickname: 'offline' }, googleUser: { id: 1 }, googleNonce: '', outbound: [], jwks: [hookJwk], jwksDown: false, jwksCalls: 0, jwksDelay: 0, jwksHangUp: false };
  let waitUntilCalls = 0;
  const fakeFetch = async (input, init = {}) => {
    const url = String(typeof input === 'string' ? input : input.url);
    provider.outbound.push(url.split('?')[0]);
    const reply = (value) => new Response(JSON.stringify(value), { status: 200, headers: { 'content-type': 'application/json' } });
    if (url.startsWith('https://kauth.kakao.com/oauth/token')) return reply({ access_token: 'at', token_type: 'bearer' });
    if (url.startsWith('https://kapi.kakao.com/v2/user/me')) return reply({ id: provider.kakaoUser.id, kakao_account: { profile: { nickname: provider.kakaoUser.nickname } } });
    if (url.startsWith('https://oauth2.googleapis.com/token')) {
      const part = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
      const claims = { iss: 'https://accounts.google.com', aud: env.GOOGLE_CLIENT_ID, sub: String(provider.googleUser.id), exp: now() + 600, nonce: provider.googleNonce };
      return reply({ id_token: `${part({ alg: 'RS256' })}.${part(claims)}.sig` });
    }
    if (url.startsWith('https://challenges.cloudflare.com/turnstile/v0/siteverify')) return reply({ success: String(init.body).includes('response=good-token') });
    if (url === 'https://kauth.kakao.com/.well-known/jwks.json') {
      provider.jwksCalls += 1;
      if (provider.jwksHangUp) {
        // Workers는 요청을 보낸 쪽이 끊으면, waitUntil에 맡기지 않은 일을 그 자리에서 버립니다.
        const before = waitUntilCalls;
        await new Promise((resolve) => setTimeout(resolve, 0));
        if (waitUntilCalls === before) throw new Error('offline: 끊긴 요청이 하던 일은 버려짐');
      }
      if (provider.jwksDelay > 0) await new Promise((resolve) => setTimeout(resolve, provider.jwksDelay));
      return provider.jwksDown ? new Response('down', { status: 503 }) : reply({ keys: provider.jwks });
    }
    throw new Error(`offline: 바깥으로 나가려는 요청을 막음 ${url}`);
  };
  const pending = [];
  const ctx = {
    waitUntil: (promise) => {
      waitUntilCalls += 1;
      pending.push(promise);
    },
  };

  // raw: 본문 글자를 그대로 보냅니다. bare: 브라우저가 붙이는 Origin 헤더 없이 보냅니다(서버가 보낸 요청 흉내).
  async function request(method, path, { cookies = {}, headers = {}, json, raw, bare = false, ip = '203.0.113.5' } = {}) {
    const sent = new Headers({ 'cf-connecting-ip': ip, ...headers });
    const cookieLine = Object.entries(cookies).map(([key, value]) => `${key}=${value}`).join('; ');
    if (cookieLine) sent.set('cookie', cookieLine);
    if (method !== 'GET' && !bare && !sent.has('origin')) sent.set('origin', env.APP_ORIGIN);
    let body;
    if (raw !== undefined) {
      body = raw;
      sent.set('content-length', String(Buffer.byteLength(raw)));
    }
    if (json !== undefined) {
      body = JSON.stringify(json);
      sent.set('content-type', 'application/json');
      sent.set('content-length', String(Buffer.byteLength(body)));
    }
    const realFetch = globalThis.fetch;
    globalThis.fetch = fakeFetch;
    try {
      // ms: 응답이 나오기까지 걸린 시간(뒤에서 마저 하는 일은 빼고).
      const startedAt = realNow();
      const response = await worker.fetch(new Request(env.APP_ORIGIN + path, { method, headers: sent, body }), env, ctx);
      const ms = realNow() - startedAt;
      await Promise.all(pending.splice(0));
      const setCookie = response.headers.getSetCookie();
      for (const line of setCookie) {
        const pair = line.split(';')[0];
        const index = pair.indexOf('=');
        if (pair.slice(index + 1) === '') delete cookies[pair.slice(0, index)];
        else cookies[pair.slice(0, index)] = pair.slice(index + 1);
      }
      const text = await response.text();
      let data = null;
      try {
        data = JSON.parse(text);
      } catch {
        data = null;
      }
      return { status: response.status, location: response.headers.get('location'), text, data, setCookie, ms };
    } finally {
      globalThis.fetch = realFetch;
    }
  }

  async function login(user, { cookies = {}, ip, query = '', provider: name = 'kakao' } = {}) {
    if (name === 'kakao') provider.kakaoUser = user;
    else provider.googleUser = user;
    const start = await request('GET', `/api/auth/${name}/start${query}`, { cookies, ip });
    if (!start.location || !start.location.startsWith('https://')) return { cookies, start, callback: start };
    const target = new URL(start.location);
    provider.googleNonce = target.searchParams.get('nonce') ?? '';
    const callback = await request('GET', `/api/auth/${name}/callback?state=${target.searchParams.get('state')}&code=c`, { cookies, ip });
    return { cookies, start, callback };
  }
  const csrf = async (cookies, ip) => (await request('GET', '/api/me', { cookies, ip })).data?.data?.csrf;
  const write = async (cookies, method, path, json, ip) => request(method, path, { cookies, json, ip, headers: { 'x-csrf-token': await csrf(cookies, ip) } });
  const count = (sqlText) => Number(db.prepare(sqlText).get().n);
  const runScheduled = async () => {
    await worker.scheduled({}, env, ctx);
    await Promise.all(pending.splice(0));
  };
  // 카카오 서버인 척 웹훅 주소로 토큰을 보냅니다.
  const hook = (token, { ip = '198.51.100.9', headers = {}, type = 'application/secevent+jwt' } = {}) =>
    request('POST', '/api/webhooks/kakao', { ip, raw: token, bare: true, headers: { 'content-type': type, ...headers } });
  return { env, db, request, login, write, count, rowsWritten, statements, provider, runScheduled, hook };
}

/* ---------- 검사 ---------- */

try {
  // 실서비스 설정
  const app = makeApp({ KAKAO_AUTH_URL: 'http://evil.example/authorize', KAKAO_TOKEN_URL: 'http://evil.example/token', TURNSTILE_VERIFY_URL: 'http://evil.example/verify', ACCESS_CERTS_URL: 'http://evil.example/certs' });
  const start = await app.request('GET', '/api/auth/kakao/start', { ip: '203.0.113.10' });
  check('OF1 실서비스 설정: 진행 쿠키는 __Host- 이름·Secure·HttpOnly·암호화', /^__Host-oauth=v1\.[\w-]+\.[\w-]+; Path=\/; HttpOnly; SameSite=Lax; Max-Age=600; Secure$/.test(start.setCookie[0] ?? ''), start.setCookie[0]);
  check('OF2 실서비스 설정: 로그인 주소 바꿔치기 설정(개발용)은 무시되고 진짜 카카오로 보냄', (start.location ?? '').startsWith('https://kauth.kakao.com/oauth/authorize?'), start.location);
  const writesBefore = app.rowsWritten();
  const flood = [];
  for (let i = 0; i < 70; i += 1) flood.push(await app.request('GET', '/api/auth/kakao/start', { ip: '203.0.113.11', headers: { 'x-test-reset': '1' } }));
  check('OF3 실서비스 설정: 테스트용 초기화 헤더는 무시됨 (60번 뒤 거부가 그대로)', flood.filter((r) => r.location === '/login?error=rate').length === 10, flood.filter((r) => r.location === '/login?error=rate').length);
  for (let i = 0; i < 200; i += 1) await app.request('GET', '/api/auth/kakao/start', { ip: `2001:db8:1:${(i + 1).toString(16)}::1` });
  for (let i = 0; i < 30; i += 1) await app.request('GET', `/api/auth/kakao/callback?code=x&state=${'A'.repeat(43)}`, { ip: '203.0.113.12', cookies: { '__Host-oauth': 'A'.repeat(43) } });
  check('OF4 로그인 시작 270번·가짜 콜백 30번이 DB에 쓴 행: 0 (보안 기록 제외)', app.rowsWritten() - writesBefore - app.count('SELECT count(*) AS n FROM security_events') === 0 && app.count('SELECT count(*) AS n FROM rate_limits') === 0, app.rowsWritten() - writesBefore);
  const member = await app.login({ id: 1001, nickname: '회원' }, { ip: '203.0.113.13' });
  const sidLine = member.callback.setCookie.find((line) => line.startsWith('__Host-sid=')) ?? '';
  check('OF5 실서비스 설정: 로그인 성공, 세션 쿠키는 __Host- 이름·Secure·HttpOnly', member.callback.location === '/' && /; HttpOnly; SameSite=Lax; Max-Age=\d+; Secure$/.test(sidLine) && app.provider.outbound.includes('https://kauth.kakao.com/oauth/token'), sidLine.replace(/=[^;]+/, '=…'));

  // 한도를 넘긴 뒤의 요청은 DB에 쓰지 않음
  for (let i = 0; i < 3; i += 1) await app.write(member.cookies, 'POST', '/api/guestbook', { body: `글 ${i}`, turnstile: 'good-token' }, '203.0.113.13');
  const limitRowsBefore = app.count('SELECT coalesce(sum(count), 0) AS n FROM rate_limits');
  const over = [];
  const memberCsrf = (await app.request('GET', '/api/me', { cookies: member.cookies, ip: '203.0.113.13' })).data.data.csrf;
  for (let i = 0; i < 6; i += 1) over.push((await app.request('POST', '/api/guestbook', { cookies: member.cookies, ip: '203.0.113.13', json: { body: '넘침', turnstile: 'good-token' }, headers: { 'x-csrf-token': memberCsrf } })).status);
  check('OF6 한도를 넘긴 글쓰기 시도는 횟수표에 쓰지 않음 (계속 눌러도 한도가 줄지 않음)', over.every((status) => status === 429) && app.count('SELECT coalesce(sum(count), 0) AS n FROM rate_limits') === limitRowsBefore, `${over.join(',')} ${limitRowsBefore}`);

  // 시간 칸 경계: 앞 칸 끝에서 3개, 새 칸 시작 직후에 또 3개는 안 됨
  const edge = makeApp();
  const edgeUser = await edge.login({ id: 2001, nickname: '경계' }, { ip: '203.0.113.20' });
  advance(Math.ceil(now() / 600) * 600 - 5 - now());
  const beforeEdge = [];
  for (let i = 0; i < 3; i += 1) beforeEdge.push((await edge.write(edgeUser.cookies, 'POST', '/api/guestbook', { body: `앞 ${i}`, turnstile: 'good-token' }, '203.0.113.20')).status);
  advance(10);
  const rightAfter = (await edge.write(edgeUser.cookies, 'POST', '/api/guestbook', { body: '경계 직후', turnstile: 'good-token' }, '203.0.113.20')).status;
  advance(300);
  const minutesLater = (await edge.write(edgeUser.cookies, 'POST', '/api/guestbook', { body: '5분 뒤', turnstile: 'good-token' }, '203.0.113.20')).status;
  check('OF7 시간 칸 경계에서 한도의 두 배를 쓰지 못함 (직후엔 거부, 시간이 지나면 허용)', beforeEdge.every((status) => status === 201) && rightAfter === 429 && minutesLater === 201, `${beforeEdge.join(',')} / ${rightAfter} / ${minutesLater}`);

  // 거부 기록은 종류별 하루 40건까지만 DB에 남음
  const crossSite = makeApp();
  for (let minute = 0; minute < 30; minute += 1) {
    for (let i = 0; i < 20; i += 1) await crossSite.request('POST', '/api/guestbook', { ip: `203.0.113.${30 + (minute % 5)}`, headers: { origin: 'https://evil.example' }, json: { body: 'x' } });
    advance(60);
  }
  const noisyRows = crossSite.count("SELECT count(*) AS n FROM security_events WHERE type = 'csrf_rejected'");
  check('OF8 거부 요청 600개를 30분에 걸쳐 보내도 DB 기록은 종류별 하루 40건까지', noisyRows > 0 && noisyRows <= 40, noisyRows);

  // 긴급 차단: 로그인
  const noLogin = makeApp({ LOGINS_ENABLED: 'false' });
  const closedStart = await noLogin.request('GET', '/api/auth/kakao/start', { ip: '203.0.113.40' });
  const closedBack = await noLogin.request('GET', `/api/auth/kakao/callback?code=x&state=${'A'.repeat(43)}`, { ip: '203.0.113.40' });
  const closedConfig = await noLogin.request('GET', '/api/config', { ip: '203.0.113.40' });
  check('OF9 LOGINS_ENABLED=false: 로그인 시작·콜백 모두 닫히고 DB 쓰기 0', closedStart.location === '/login?error=closed' && closedBack.location === '/login?error=closed' && closedConfig.data.data.providers.length === 0 && noLogin.rowsWritten() === 0, `${closedStart.location} ${closedBack.location} ${noLogin.rowsWritten()}`);

  // 긴급 차단: 글쓰기 (보안 기록도 DB에 쓰지 않음)
  const noWrite = makeApp({ WRITES_ENABLED: 'false' });
  const quiet = await noWrite.login({ id: 3001, nickname: '조용' }, { ip: '203.0.113.50' });
  const baseline = noWrite.rowsWritten();
  const closedPost = await noWrite.write(quiet.cookies, 'POST', '/api/guestbook', { body: '닫힘', turnstile: 'good-token' }, '203.0.113.50');
  const closedNick = await noWrite.write(quiet.cookies, 'PATCH', '/api/me', { nickname: '바꿈' }, '203.0.113.50');
  for (let i = 0; i < 20; i += 1) await noWrite.request('POST', '/api/guestbook', { ip: '203.0.113.51', headers: { origin: 'https://evil.example' }, json: { body: 'x' } });
  for (let i = 0; i < 20; i += 1) await noWrite.request('GET', '/api/admin/letters', { ip: '203.0.113.52' });
  check('OF10 WRITES_ENABLED=false: 글·닉네임 변경이 닫히고, 거부 요청도 DB에 기록하지 않음', closedPost.status === 503 && closedNick.status === 503 && noWrite.rowsWritten() === baseline, `${closedPost.status}/${closedNick.status} +${noWrite.rowsWritten() - baseline}`);

  // 긴급 차단: 새 가입과 로그인 방식 연결
  const settled = makeApp();
  const old = await settled.login({ id: 4001, nickname: '기존 회원' }, { ip: '203.0.113.60' });
  settled.env.SIGNUPS_ENABLED = 'false';
  const stranger = await settled.login({ id: 4002, nickname: '새 사람' }, { ip: '203.0.113.61' });
  const linkTry = await settled.login({ id: 9009 }, { cookies: old.cookies, ip: '203.0.113.60', query: '?link=1', provider: 'google' });
  const relogin = await settled.login({ id: 4001, nickname: '기존 회원' }, { ip: '203.0.113.62' });
  check('OF11 SIGNUPS_ENABLED=false: 새 가입과 새 로그인 방식 연결은 닫히고, 기존 회원 로그인은 됨', stranger.callback.location === '/login?error=closed' && linkTry.callback.location === '/account?notice=closed' && settled.count('SELECT count(*) AS n FROM identities') === 1 && relogin.callback.location === '/', `${stranger.callback.location} ${linkTry.callback.location} ${relogin.callback.location}`);

  // 정리 작업: 한 번에 지우는 상한보다 많이 쌓여 있어도 모두 지움
  const dusty = makeApp();
  const past = now() - 10;
  dusty.db.exec('BEGIN');
  const addLimit = dusty.db.prepare('INSERT INTO rate_limits (key, window_start, count, expires_at) VALUES (?, 0, 1, ?)');
  for (let i = 0; i < 12000; i += 1) addLimit.run(`old:${i}`, past);
  addLimit.run('fresh', now() + 600);
  const addUsed = dusty.db.prepare('INSERT INTO oauth_used (state_hash, expires_at) VALUES (?, ?)');
  for (let i = 0; i < 6000; i += 1) addUsed.run(`used${i}`, past);
  const addEvent = dusty.db.prepare('INSERT INTO security_events (id, at, type) VALUES (?, ?, ?)');
  for (let i = 0; i < 6000; i += 1) addEvent.run(`event${i}`, now() - 91 * 86400, 'old');
  addEvent.run('recent', now() - 86400, 'recent');
  dusty.db.exec('COMMIT');
  await dusty.runScheduled();
  const leftover = [dusty.count('SELECT count(*) AS n FROM rate_limits'), dusty.count('SELECT count(*) AS n FROM oauth_used'), dusty.count('SELECT count(*) AS n FROM security_events')];
  check('OF12 정리 작업 한 번으로 만료된 행 24,000개를 모두 지우고, 아직 쓰는 행은 남김', leftover.join() === '1,0,1', leftover.join());

  // 동시에 들어온 같은 사람의 첫 로그인: 오류 없이 한 계정으로
  const twin = makeApp();
  const twinUser = { id: 5001, nickname: '쌍둥이' };
  const [one, two] = await Promise.all([twin.login(twinUser, { ip: '203.0.113.70' }), twin.login(twinUser, { ip: '203.0.113.71' })]);
  check('OF13 같은 사람의 첫 로그인이 겹쳐도 500 없이 계정 하나', one.callback.status === 302 && two.callback.status === 302 && twin.count('SELECT count(*) AS n FROM users') === 1 && twin.count('SELECT count(*) AS n FROM identities') === 1, `${one.callback.status}/${two.callback.status}`);

  // ----- 2차 재공격에서 나온 것 -----

  // 다른 사이트가 방문자의 브라우저로 보낸 요청으로 그 방문자의 한도를 채우기
  const site = makeApp();
  const crossImage = { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'no-cors', 'sec-fetch-dest': 'image' };
  const visitor = await site.login({ id: 6001, nickname: '방문자A' }, { ip: '203.0.113.80' });
  let crossRefused = 0;
  for (let i = 0; i < 1600; i += 1) if ((await site.request('GET', '/api/config', { ip: '203.0.113.80', headers: crossImage })).status === 403) crossRefused += 1;
  for (let i = 0; i < 40; i += 1) await site.request('GET', `/api/auth/kakao/callback?code=x&state=${'A'.repeat(43)}`, { ip: '203.0.113.80', headers: crossImage });
  const afterPoison = await site.request('GET', '/api/me', { cookies: visitor.cookies, ip: '203.0.113.80' });
  const adminAfterPoison = await site.request('GET', '/admin/', { ip: '203.0.113.80' });
  advance(700);
  const loginAfterPoison = await site.login({ id: 6001, nickname: '방문자A' }, { ip: '203.0.113.80' });
  check('OF14 다른 사이트발 요청 1,640개는 모두 거부되고, 그 주소의 API·관리자 화면·로그인은 잠기지 않음', crossRefused === 1600 && afterPoison.status === 200 && adminAfterPoison.status === 403 && loginAfterPoison.callback.location === '/', `${crossRefused} ${afterPoison.status}/${adminAfterPoison.status}/${loginAfterPoison.callback.location}`);

  // 거부된 가입 시도가 같은 주소의 가입 수를 깎기
  const shared = makeApp();
  const greedy = { id: 7001, nickname: '되풀이' };
  const greedyRounds = [];
  for (let i = 0; i < 10; i += 1) {
    const round = await shared.login(greedy, { ip: '203.0.113.81' });
    greedyRounds.push(round.callback.location);
    if (round.cookies['__Host-sid']) await shared.write(round.cookies, 'DELETE', '/api/me', undefined, '203.0.113.81');
  }
  const neighbour = await shared.login({ id: 7002, nickname: '이웃' }, { ip: '203.0.113.81' });
  check('OF15 한 사람이 가입 한도를 넘겨 계속 시도해도 같은 주소의 다른 사람은 가입할 수 있음', greedyRounds.filter((location) => location === '/').length === 3 && greedyRounds.filter((location) => location === '/login?error=rate').length === 7 && neighbour.callback.location === '/', `${greedyRounds.join(' ')} / ${neighbour.callback.location}`);

  // 주소를 수만 개 바꿔 가며 메모리 횟수표를 가득 채워 계정 쪽 제한을 지우기
  const crowded = makeApp();
  advance(3600 - (now() % 3600) + 5);
  const hammerUser = { id: 8001, nickname: '망치' };
  const beforeFlood = [];
  for (let i = 0; i < 12; i += 1) beforeFlood.push((await crowded.login(hammerUser, { ip: '203.0.113.82' })).callback.location);
  for (let i = 0; i < 25000; i += 1) await crowded.request('GET', '/api/config', { ip: `10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}` });
  const afterFlood = (await crowded.login(hammerUser, { ip: '203.0.113.82' })).callback.location;
  check('OF16 주소 25,000개로 횟수표를 채워도 계정의 로그인 제한(1시간 10번)은 지워지지 않음', beforeFlood.filter((location) => location === '/').length === 10 && afterFlood === '/login?error=rate', `${beforeFlood.filter((location) => location === '/').length} / ${afterFlood}`);

  // 한 로그인의 하루 상한(DB): 메모리 제한이 매시간 새로 시작해도 하루 30번까지
  const daily = makeApp();
  const dailyUser = { id: 8101, nickname: '하루' };
  let dailyOk = 0;
  for (let hour = 0; hour < 5; hour += 1) {
    for (let i = 0; i < 10; i += 1) if ((await daily.login(dailyUser, { ip: `203.0.113.${100 + hour}` })).callback.location === '/') dailyOk += 1;
    advance(3600);
  }
  check('OF17 한 로그인으로 하루에 로그인할 수 있는 횟수는 30번까지', dailyOk === 30, dailyOk);

  // 가입과 연결이 같은 초에 일어나도 "처음 가입한 방식"은 바뀌지 않음
  let firstKept = 0;
  for (let trial = 0; trial < 12; trial += 1) {
    const quick = makeApp();
    const owner = await quick.login({ id: 9000 + trial, nickname: '빠름' }, { ip: `203.0.113.${120 + trial}` });
    await quick.login({ id: 990000 + trial }, { cookies: owner.cookies, ip: `203.0.113.${120 + trial}`, query: '?link=1', provider: 'google' });
    const linked = (await quick.request('GET', '/api/me', { cookies: owner.cookies, ip: `203.0.113.${120 + trial}` })).data.data.user.linked;
    if (linked.length === 2 && linked[0].provider === 'kakao' && linked[0].removable === false && linked[1].removable === true) firstKept += 1;
  }
  check('OF18 가입과 연결이 같은 초에 일어나도 처음 가입한 방식이 해제 불가로 남음 (12번 중 12번)', firstKept === 12, firstKept);

  // 해제와 동시에 끝난 로그인: 그 방식이 이미 떼어졌으면 세션이 만들어지지 않음
  const racing = makeApp();
  const host = await racing.login({ id: 9501, nickname: '주인장' }, { ip: '203.0.113.140' });
  await racing.login({ id: 995001 }, { cookies: host.cookies, ip: '203.0.113.140', query: '?link=1', provider: 'google' });
  const hostId = racing.db.prepare('SELECT id FROM users LIMIT 1').get().id;
  const store = await import('../src/store.js');
  racing.db.prepare("DELETE FROM identities WHERE provider = 'google'").run();
  const lateSession = await store.createSession(racing.env, hostId, 'google', '995001');
  const liveSession = await store.createSession(racing.env, hostId, 'kakao', '9501');
  check('OF19 이미 해제된 로그인 방식으로는 세션이 만들어지지 않음', lateSession === null && typeof liveSession === 'string', `${lateSession} / ${typeof liveSession}`);

  // ----- 카카오 연결 해제 웹훅 (POST /api/webhooks/kakao) -----

  const { resetWebhookKeysForTests } = await import('../src/webhook.js');
  const errOf = (response) => `${response.status}:${response.data?.err ?? ''}`;

  // 가짜 토큰으로 남의 계정 지우기
  resetWebhookKeysForTests();
  const hooked = makeApp();
  const solo = await hooked.login({ id: 20001, nickname: '카카오만' }, { ip: '203.0.113.150' });
  await hooked.write(solo.cookies, 'POST', '/api/guestbook', { body: '남길 글', turnstile: 'good-token' }, '203.0.113.150');
  await hooked.write(solo.cookies, 'POST', '/api/letters', { title: '편지', body: '내용', turnstile: 'good-token' }, '203.0.113.150');
  const hmacWithPublicKey = (head, body) => createHmac('sha256', hookKeys.publicKey.export({ type: 'spki', format: 'pem' })).update(`${head}.${body}`).digest('base64url');
  const swap = (token, signature) => `${token.split('.').slice(0, 2).join('.')}.${signature}`;
  const hs256 = mintSet(20001, { header: { alg: 'HS256' }, signature: 'x' });
  const forgeries = [
    ['남의 키로 서명', mintSet(20001, { key: strangerKeys.privateKey }), '400:invalid_key'],
    ['서명 없음(alg none)', mintSet(20001, { header: { alg: 'none' }, signature: 'AA' }), '400:invalid_request'],
    ['HS256으로 바꿔치기', swap(hs256, hmacWithPublicKey(...hs256.split('.'))), '400:invalid_request'],
    ['로그인용 토큰 모양(typ JWT)', mintSet(20001, { header: { typ: 'JWT' } }), '400:invalid_request'],
    ['다른 앱 대상', mintSet(20001, { claims: { aud: 'someone-else' } }), '400:invalid_audience'],
    ['비슷한 이름의 발급자', mintSet(20001, { claims: { iss: 'https://kauth.kakao.com.evil.example' } }), '400:invalid_issuer'],
    ['진짜 서명에 다른 내용 붙이기', swap(mintSet(20001, { signature: 'x' }), mintSet(99).split('.')[2]), '400:invalid_key'],
    ['하루 넘은 토큰', mintSet(20001, { at: now() - 90000 }), '400:invalid_request'],
    ['미래의 토큰', mintSet(20001, { at: now() + 3600 }), '400:invalid_request'],
    ['이벤트 없는 토큰', mintSet(20001, { claims: { events: 'none' } }), '400:invalid_request'],
    ['토큰이 아닌 글자', 'not-a-token', '400:invalid_request'],
  ];
  const beforeForgery = { statements: hooked.statements(), events: hooked.count('SELECT count(*) AS n FROM security_events') };
  const forgeryResults = [];
  for (const [index, [name, token, expected]] of forgeries.entries()) {
    const got = errOf(await hooked.hook(token, { ip: `198.51.100.${10 + index}` }));
    if (got !== expected) forgeryResults.push(`${name} ${got}`);
  }
  const forgeryEvents = hooked.count('SELECT count(*) AS n FROM security_events') - beforeForgery.events;
  check(
    'OF20 가짜 웹훅 토큰 11가지(남의 키, 서명 없음, 알고리즘 바꿔치기, 다른 대상·발급자, 오래됨 등)는 모두 거부되고 계정은 그대로',
    forgeryResults.length === 0 && hooked.count('SELECT count(*) AS n FROM users') === 1 && hooked.count('SELECT count(*) AS n FROM guestbook') === 1,
    forgeryResults.join(' | '),
  );
  check('OF21 거부된 웹훅 요청은 DB를 읽지도 쓰지도 않음 (거부 기록 제외)', hooked.statements() - beforeForgery.statements === forgeryEvents && forgeryEvents > 0, `${hooked.statements() - beforeForgery.statements} / ${forgeryEvents}`);

  // 진짜 알림: 카카오만 쓰는 계정은 통째로 삭제
  const realUnlink = await hooked.hook(mintSet(20001));
  const soloAfter = await hooked.request('GET', '/api/me', { cookies: solo.cookies, ip: '203.0.113.150' });
  const leftRows = ['users', 'identities', 'sessions', 'guestbook', 'letters'].map((table) => hooked.count(`SELECT count(*) AS n FROM ${table}`));
  check('OF22 카카오가 서명한 연결 해제 알림: 202(본문 없음), 계정·글·편지·세션·로그인 방식이 모두 삭제됨', realUnlink.status === 202 && realUnlink.text === '' && leftRows.join() === '0,0,0,0,0' && soloAfter.data.data.user === null, `${realUnlink.status} ${leftRows.join()}`);
  const repeat = await hooked.hook(mintSet(20001));
  const nobody = await hooked.hook(mintSet(77777777));
  check('OF23 이미 지운 사용자·모르는 사용자의 알림도 202 (카카오가 재전송하지 않게)', repeat.status === 202 && nobody.status === 202, `${repeat.status}/${nobody.status}`);

  // 로그인 방식이 둘인 계정
  const mixed = makeApp();
  const kakaoFirst = await mixed.login({ id: 20002, nickname: '카카오먼저' }, { ip: '203.0.113.151' });
  await mixed.login({ id: 930002 }, { cookies: kakaoFirst.cookies, ip: '203.0.113.151', query: '?link=1', provider: 'google' });
  const googleFirst = await mixed.login({ id: 930003 }, { ip: '203.0.113.152', provider: 'google' });
  await mixed.login({ id: 20003, nickname: '나중카카오' }, { cookies: googleFirst.cookies, ip: '203.0.113.152', query: '?link=1' });
  await mixed.write(googleFirst.cookies, 'POST', '/api/guestbook', { body: '구글 계정의 글', turnstile: 'good-token' }, '203.0.113.152');
  const linkedBefore = mixed.count('SELECT count(*) AS n FROM identities');
  const dropFirst = await mixed.hook(mintSet(20002), { ip: '198.51.100.30' });
  const dropSecond = await mixed.hook(mintSet(20003), { ip: '198.51.100.30' });
  const googleSessionAfter = await mixed.request('GET', '/api/me', { cookies: googleFirst.cookies, ip: '203.0.113.152' });
  const googleAgain = await mixed.login({ id: 930003 }, { ip: '203.0.113.152', provider: 'google' });
  const googleMe = await mixed.request('GET', '/api/me', { cookies: googleAgain.cookies, ip: '203.0.113.152' });
  check(
    'OF24 카카오가 처음 가입한 방식이면 계정 삭제, 나중에 덧붙인 방식이면 카카오만 떼고 모든 기기 로그아웃 (글은 남고 구글로 다시 로그인됨)',
    linkedBefore === 4 && dropFirst.status === 202 && dropSecond.status === 202 && mixed.count('SELECT count(*) AS n FROM users') === 1 && mixed.count("SELECT count(*) AS n FROM identities WHERE provider = 'kakao'") === 0 &&
      googleSessionAfter.data.data.user === null && googleAgain.callback.location === '/' && googleMe.data.data.user.linked.length === 1 && mixed.count('SELECT count(*) AS n FROM guestbook') === 1,
    `${linkedBefore} ${dropFirst.status}/${dropSecond.status} users=${mixed.count('SELECT count(*) AS n FROM users')} ${googleAgain.callback.location}`,
  );

  // 늦게 온 알림·다시 보낸 알림이 그 뒤에 다시 가입한 계정을 지우기
  const again = makeApp();
  const returning = { id: 20004, nickname: '돌아온 사람' };
  await again.login(returning, { ip: '203.0.113.153' });
  const lateNotice = await again.hook(mintSet(20004, { at: now() - 3600 }), { ip: '198.51.100.31' });
  const keptAfterLate = again.count('SELECT count(*) AS n FROM users');
  advance(120);
  const captured = mintSet(20004);
  const freshNotice = await again.hook(captured, { ip: '198.51.100.31' });
  const goneAfterFresh = again.count('SELECT count(*) AS n FROM users');
  advance(120);
  await again.login(returning, { ip: '203.0.113.153' });
  const replayed = await again.hook(captured, { ip: '198.51.100.31' });
  check('OF25 가입보다 먼저 일어난 알림과, 다시 가입한 뒤 되풀이해 보낸 알림은 계정을 지우지 못함', lateNotice.status === 202 && keptAfterLate === 1 && freshNotice.status === 202 && goneAfterFresh === 0 && replayed.status === 202 && again.count('SELECT count(*) AS n FROM users') === 1, `${keptAfterLate}/${goneAfterFresh}/${again.count('SELECT count(*) AS n FROM users')}`);

  // 다른 사람을 가리키는 알림, 처리하지 않는 이벤트, 이상한 회원번호
  const pair = makeApp();
  const victim = await pair.login({ id: 20006, nickname: '피해자' }, { ip: '203.0.113.154' });
  const crossed = await pair.hook(mintSet(20005, { claims: { events: { [UNLINKED]: { subject: subjectOf(20006) } } } }), { ip: '198.51.100.32' });
  const otherEvent = await pair.hook(mintSet(20006, { claims: { events: { [TOKENS_REVOKED]: { subject: subjectOf(20006) } } } }), { ip: '198.51.100.32' });
  const oddIds = [];
  for (const odd of ['0', '1e3', '20006 ', '-20006', '2000620006200062000620006']) oddIds.push((await pair.hook(mintSet(odd), { ip: '198.51.100.32' })).status);
  const victimStill = await pair.request('GET', '/api/me', { cookies: victim.cookies, ip: '203.0.113.154' });
  check('OF26 토큰의 대상과 이벤트의 대상이 다르거나, 처리하지 않는 이벤트이거나, 회원번호 모양이 아니면 아무것도 지우지 않음', crossed.status === 202 && otherEvent.status === 202 && oddIds.every((status) => status === 202) && victimStill.data.data.user?.nickname === '피해자', `${crossed.status}/${otherEvent.status}/${oddIds.join()}`);

  // 브라우저를 거쳐 보내기, 형식·크기·메서드
  const validForVictim = mintSet(20006);
  const viaBrowser = await pair.hook(validForVictim, { ip: '198.51.100.33', headers: { origin: 'https://wonnyoi.com' } });
  const viaSameSite = await pair.hook(validForVictim, { ip: '198.51.100.33', headers: { 'sec-fetch-site': 'same-origin' } });
  const viaCrossSite = await pair.hook(validForVictim, { ip: '198.51.100.33', headers: { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'no-cors' } });
  const asJson = await pair.hook(validForVictim, { ip: '198.51.100.33', type: 'application/json' });
  const tooBig = await pair.hook(`${validForVictim}${'A'.repeat(9000)}`, { ip: '198.51.100.33' });
  const byGet = await pair.request('GET', '/api/webhooks/kakao', { ip: '198.51.100.33' });
  const byPut = await pair.request('PUT', '/api/webhooks/kakao', { ip: '198.51.100.33', raw: validForVictim, bare: true });
  const noKakao = makeApp({ KAKAO_CLIENT_ID: '' });
  const disabled = await noKakao.hook(mintSet(1), { ip: '198.51.100.33' });
  check(
    'OF27 브라우저가 보낸 요청(Origin·Sec-Fetch-Site)은 진짜 토큰이어도 403, 다른 형식 415, 큰 본문 413, GET 404, PUT 405, 카카오 설정이 없으면 404',
    [viaBrowser.status, viaSameSite.status, viaCrossSite.status, asJson.status, tooBig.status, byGet.status, byPut.status, disabled.status].join() === '403,403,403,415,413,404,405,404' && pair.count('SELECT count(*) AS n FROM users') === 1,
    [viaBrowser.status, viaSameSite.status, viaCrossSite.status, asJson.status, tooBig.status, byGet.status, byPut.status, disabled.status].join(),
  );

  // 공개키 받아 오기: 가짜 토큰으로 카카오에 나가는 요청을 늘리기, 개발용 주소 바꿔치기
  resetWebhookKeysForTests();
  const keyed = makeApp({ KAKAO_JWKS_URL: 'http://evil.example/jwks' });
  await keyed.login({ id: 20007, nickname: '열쇠' }, { ip: '203.0.113.155' });
  const unknownKids = [];
  for (let i = 0; i < 40; i += 1) unknownKids.push(errOf(await keyed.hook(mintSet(20007, { key: strangerKeys.privateKey, header: { kid: `fake-${i}` } }), { ip: `198.51.101.${i + 1}` })));
  const callsAfterFlood = keyed.provider.jwksCalls;
  check(
    'OF28 모르는 키 번호 40개는 모두 503(가짜라고 단정하지 않음)이고 카카오 공개키는 한 번만 받아 옴, 실서비스 설정에서는 개발용 주소 바꿔치기가 무시됨',
    unknownKids.every((result) => result === '503:') && callsAfterFlood === 1 && !keyed.provider.outbound.some((url) => url.includes('evil.example')) && keyed.count('SELECT count(*) AS n FROM users') === 1,
    `${callsAfterFlood} ${[...new Set(unknownKids)].join()}`,
  );

  // 카카오 공개키 주소가 잠깐 죽었을 때: "가짜"라고 답하지 않고 나중에 다시 보내게 함
  resetWebhookKeysForTests();
  const flaky = makeApp();
  await flaky.login({ id: 20008, nickname: '기다림' }, { ip: '203.0.113.156' });
  flaky.provider.jwksDown = true;
  const whileDown = [];
  for (let i = 0; i < 10; i += 1) whileDown.push((await flaky.hook(mintSet(20008), { ip: `198.51.102.${i + 1}` })).status);
  const callsWhileDown = flaky.provider.jwksCalls;
  advance(31);
  flaky.provider.jwksDown = false;
  const afterRecovery = await flaky.hook(mintSet(20008), { ip: '198.51.102.50' });
  check('OF29 공개키를 받지 못하는 동안은 503(카카오가 재전송)이고 30초에 한 번만 다시 시도, 복구되면 정상 처리', whileDown.every((status) => status === 503) && callsWhileDown === 1 && afterRecovery.status === 202 && flaky.count('SELECT count(*) AS n FROM users') === 0, `${[...new Set(whileDown)].join()} calls=${callsWhileDown} ${afterRecovery.status}`);

  // 카카오가 키를 바꿨을 때: 새 키 번호를 보면 목록을 다시 받아 옴(1분에 한 번까지)
  await flaky.login({ id: 20009, nickname: '새 열쇠' }, { ip: '203.0.113.157' });
  advance(61);
  flaky.provider.jwks = [nextHookJwk];
  const rotated = await flaky.hook(mintSet(20009, { key: nextHookKeys.privateKey, header: { kid: 'hook-2' } }), { ip: '198.51.102.51' });
  const oldKey = await flaky.hook(mintSet(20009), { ip: '198.51.102.52' });
  check('OF30 카카오가 서명 키를 바꾸면 새 키로 검증하고, 목록에서 빠진 예전 키의 토큰은 처리하지 않음(503)', rotated.status === 202 && flaky.count('SELECT count(*) AS n FROM users') === 0 && errOf(oldKey) === '503:' && flaky.count('SELECT count(*) AS n FROM identities') === 0, `${rotated.status} ${errOf(oldKey)}`);

  // 한 주소에서 퍼붓기
  const flooded = makeApp();
  const burst = [];
  for (let i = 0; i < 36; i += 1) burst.push((await flooded.hook('not-a-token', { ip: '198.51.103.1' })).status);
  const neighbourHook = await flooded.hook('not-a-token', { ip: '198.51.103.2' });
  check('OF31 웹훅 주소는 한 접속 주소당 1분에 30번까지 (넘으면 429, 다른 주소는 영향 없음)', burst.filter((status) => status === 400).length === 30 && burst.filter((status) => status === 429).length === 6 && neighbourHook.status === 400, `${burst.filter((status) => status === 400).length}/${burst.filter((status) => status === 429).length}/${neighbourHook.status}`);

  // ----- 웹훅 적대적 검토(3차)에서 나온 것 -----

  const skippedRows = (target, why) => target.count(`SELECT count(*) AS n FROM security_events WHERE type = 'webhook_skipped' AND detail = 'kakao:${why}'`);
  const kakaoRows = (target, uid) => target.count(`SELECT count(*) AS n FROM identities WHERE provider = 'kakao' AND provider_uid = '${uid}'`);

  // 서명은 맞지만 아무것도 지우지 않은 알림: 이유가 기록으로 남아야 함. 연결 해제 이벤트가 토큰의 뒤쪽에 있어도 처리해야 함.
  advance(61);
  resetWebhookKeysForTests();
  const logged = makeApp();
  await logged.login({ id: 20012, nickname: '기록' }, { ip: '203.0.113.160' });
  const oddSubject = await logged.hook(mintSet(20012, { claims: { events: { [UNLINKED]: { subject: { subject_type: 'email', email: 'someone@example.test' } } } } }), { ip: '198.51.104.1' });
  const earlier = await logged.hook(mintSet(20012, { at: now() - 3600 }), { ip: '198.51.104.1' });
  const unknownUser = await logged.hook(mintSet(88888888), { ip: '198.51.104.1' });
  const keptAfterSkips = kakaoRows(logged, 20012);
  const skipReasons = ['subject', 'stale', 'no_account'].map((why) => skippedRows(logged, why));
  const manyEvents = {};
  for (let i = 0; i < 10; i += 1) manyEvents[`https://schemas.openid.net/secevent/risc/event-type/filler-${String.fromCharCode(97 + i)}`] = { subject: subjectOf(20012) };
  manyEvents[UNLINKED] = { subject: subjectOf(20012), reason: 'UNLINK_FROM_APPS' };
  const buried = await logged.hook(mintSet(20012, { claims: { events: manyEvents } }), { ip: '198.51.104.1' });
  check(
    'OF32 서명은 맞지만 처리하지 않은 알림(대상을 읽을 수 없음·가입보다 먼저 일어남·없는 사용자)은 이유가 기록되고, 11번째에 들어 있는 연결 해제 이벤트도 처리됨',
    [oddSubject.status, earlier.status, unknownUser.status, buried.status].join() === '202,202,202,202' && keptAfterSkips === 1 && skipReasons.join() === '1,1,1' && kakaoRows(logged, 20012) === 0,
    `${[oddSubject.status, earlier.status, unknownUser.status, buried.status].join()} kept=${keptAfterSkips} reasons=${skipReasons.join()} left=${kakaoRows(logged, 20012)}`,
  );

  // 늦게 오거나 다시 온 알림이 "돌아온 사람"의 계정을 지우기
  resetWebhookKeysForTests();
  const order = makeApp();
  const comeback = { id: 20013, nickname: '다시 온 사람' };
  await order.login(comeback, { ip: '203.0.113.161' });
  advance(600);
  const undelivered = mintSet(20013); // 카카오에서 연결을 끊었지만 알림은 아직 도착하지 않음
  advance(60);
  await order.login(comeback, { ip: '203.0.113.161' }); // 그 사이 카카오에서 다시 동의하고 같은 로그인으로 들어옴
  const lateAfterReturn = await order.hook(undelivered, { ip: '198.51.104.2' });
  const keptReturn = kakaoRows(order, 20013);
  // 5초 경계: 로그인보다 6초 앞선 이벤트는 건드리지 않고, 5초 앞선 이벤트는 처리
  await order.login({ id: 20014, nickname: '경계' }, { ip: '203.0.113.162' });
  const seenAt = order.count("SELECT seen_at AS n FROM identities WHERE provider_uid = '20014'");
  await order.hook(mintSet(20014, { at: seenAt - 6 }), { ip: '198.51.104.2' });
  const keptAtSix = kakaoRows(order, 20014);
  await order.hook(mintSet(20014, { at: seenAt - 5 }), { ip: '198.51.104.2' });
  const goneAtFive = kakaoRows(order, 20014);
  // 처리한 알림이 다시 옴: 그 5초 사이에 다시 가입했더라도 두 번 처리하지 않음
  const twice = { id: 20015, nickname: '두 번' };
  await order.login(twice, { ip: '203.0.113.163' });
  const once = mintSet(20015);
  await order.hook(once, { ip: '198.51.104.2' });
  const goneOnce = kakaoRows(order, 20015);
  await order.login(twice, { ip: '203.0.113.163' });
  await order.hook(once, { ip: '198.51.104.2' });
  const keptTwice = kakaoRows(order, 20015);
  // 계정이 없을 때 온 알림이 다시 옴: 그 사이 가입한 계정을 지우지 않음
  const beforeSignup = mintSet(20016);
  await order.hook(beforeSignup, { ip: '198.51.104.2' });
  await order.login({ id: 20016, nickname: '나중 가입' }, { ip: '203.0.113.164' });
  await order.hook(beforeSignup, { ip: '198.51.104.2' });
  const keptLateSignup = kakaoRows(order, 20016);
  check(
    'OF33 알림보다 나중에 같은 로그인으로 돌아온 사람, 5초 경계, 이미 처리한 알림의 재전송, 가입 전에 온 알림의 재전송은 계정을 지우지 못함',
    lateAfterReturn.status === 202 && [keptReturn, keptAtSix, goneAtFive, goneOnce, keptTwice, keptLateSignup].join() === '1,1,0,0,1,1' && skippedRows(order, 'repeat') === 2,
    `${lateAfterReturn.status} ${[keptReturn, keptAtSix, goneAtFive, goneOnce, keptTwice, keptLateSignup].join()} repeat=${skippedRows(order, 'repeat')}`,
  );

  // 카카오 서버 한 주소에서 진짜 알림이 몰려도 한도에 걸리지 않음(가짜 요청의 한도는 그대로)
  // 진짜 알림은 IPv6 주소 하나에서 1600개를 보냅니다. 돌려놓아야 하는 규칙 다섯 개가 한 번에 걸리는 양입니다
  // (주소별 1분 30번, /48별 1분 300번, 공통 1분 150번, 공통 /48 1분 1500번, 공통 1시간 1500번).
  resetWebhookKeysForTests();
  advance(3600 - (now() % 3600) + 1);
  const busy = makeApp();
  let realAccepted = 0;
  for (let i = 0; i < 1600; i += 1) if ((await busy.hook(mintSet(70000 + i), { ip: '2001:db8:105::1' })).status === 202) realAccepted += 1;
  const junkAfter = [];
  for (let i = 0; i < 36; i += 1) junkAfter.push((await busy.hook('not-a-token', { ip: '2001:db8:105::1' })).status);
  // 공개키 확인까지 가는 가짜(아는 키 번호에 남의 서명, 모르는 키 번호)도 한도에서 빼 주지 않음: 돌려놓는 것은 서명이 확인된 뒤에만
  const forgedBurst = [];
  for (let i = 0; i < 36; i += 1) forgedBurst.push((await busy.hook(mintSet(70000 + i, { key: strangerKeys.privateKey }), { ip: '198.51.105.2' })).status);
  const unknownBurst = [];
  for (let i = 0; i < 36; i += 1) unknownBurst.push((await busy.hook(mintSet(70000 + i, { key: strangerKeys.privateKey, header: { kid: `fake-${i}` } }), { ip: '198.51.105.3' })).status);
  // 받아 주는 기간이 지난 진짜 토큰도 빼 주지 않음(손에 넣은 옛 토큰을 한도 없이 되풀이해 보내지 못하게)
  const expiredBurst = [];
  const expiredNotice = mintSet(70000, { at: now() - 3 * 86400 });
  for (let i = 0; i < 36; i += 1) expiredBurst.push((await busy.hook(expiredNotice, { ip: '198.51.105.5' })).status);
  // 알림 하나에 한 번만 돌려놓음: 가짜 20개 + 진짜 50개 뒤에는 그 주소에 10번이 남아 있어야 함
  for (let i = 0; i < 20; i += 1) await busy.hook('not-a-token', { ip: '198.51.105.4' });
  for (let i = 0; i < 50; i += 1) await busy.hook(mintSet(73000 + i), { ip: '198.51.105.4' });
  const mixedTail = [];
  for (let i = 0; i < 16; i += 1) mixedTail.push((await busy.hook('not-a-token', { ip: '198.51.105.4' })).status);
  const firstThenLimited = (list, status) => list.slice(0, 30).every((got) => got === status) && list.slice(30).every((got) => got === 429);
  check(
    'OF34 한 주소에서 온 진짜 알림 1600개는 모두 202(한도에서 뺌)이고, 가짜 요청(토큰이 아님·남의 서명·모르는 키 번호·기간이 지난 토큰)은 30번까지만 받으며, 알림 하나에 한 번만 돌려놓음',
    realAccepted === 1600 && firstThenLimited(junkAfter, 400) && firstThenLimited(forgedBurst, 400) && firstThenLimited(unknownBurst, 503) && firstThenLimited(expiredBurst, 400) &&
      mixedTail.filter((got) => got === 400).length === 10 && mixedTail.filter((got) => got === 429).length === 6,
    `${realAccepted} junk=${junkAfter.filter((got) => got === 429).length} forged=${[...new Set(forgedBurst)].join()} unknown=${[...new Set(unknownBurst)].join()} expired=${[...new Set(expiredBurst)].join()} mixed=${mixedTail.filter((got) => got === 400).length}/${mixedTail.filter((got) => got === 429).length}`,
  );

  // 공개키를 받아 오는 동안 함께 도착한 알림
  resetWebhookKeysForTests();
  const cold = makeApp();
  cold.provider.jwksDelay = 300;
  const together = await Promise.all([0, 1, 2, 3, 4].map((i) => cold.hook(mintSet(71000 + i), { ip: `198.51.106.${i + 1}` })));
  check('OF35 공개키를 받아 오는 중에 함께 도착한 알림 5개는 기다렸다가 모두 처리되고(503 없음), 공개키는 한 번만 받아 옴', together.every((response) => response.status === 202) && cold.provider.jwksCalls === 1, `${together.map((response) => response.status).join()} calls=${cold.provider.jwksCalls}`);

  // 카카오 공개키 주소가 오래 죽어 있을 때: 하루 안에 받은 키로는 계속 확인
  resetWebhookKeysForTests();
  const outage = makeApp();
  await outage.login({ id: 20017, nickname: '장애 중' }, { ip: '203.0.113.165' });
  await outage.login({ id: 20018, nickname: '하루 뒤' }, { ip: '203.0.113.166' });
  const warm = await outage.hook(mintSet(72000), { ip: '198.51.107.1' });
  outage.provider.jwksDown = true;
  advance(3700);
  const duringOutage = await outage.hook(mintSet(20017), { ip: '198.51.107.1' });
  const goneDuringOutage = kakaoRows(outage, 20017);
  advance(86400);
  const tooStale = await outage.hook(mintSet(20018), { ip: '198.51.107.1' });
  check(
    'OF36 공개키 주소가 죽어 있어도 받은 지 하루가 안 된 키로는 진짜 알림을 처리하고, 하루가 넘으면 503(재전송 요청)',
    warm.status === 202 && duringOutage.status === 202 && goneDuringOutage === 0 && tooStale.status === 503 && kakaoRows(outage, 20018) === 1 && outage.provider.jwksCalls === 3,
    `${warm.status}/${duringOutage.status}/${tooStale.status} gone=${goneDuringOutage} kept=${kakaoRows(outage, 20018)} calls=${outage.provider.jwksCalls}`,
  );

  // 글쓰기 긴급 차단 중에 온 연결 해제 알림
  resetWebhookKeysForTests();
  const frozen = makeApp({ WRITES_ENABLED: 'false' });
  await frozen.login({ id: 20019, nickname: '차단 중' }, { ip: '203.0.113.167' });
  for (let i = 0; i < 5; i += 1) await frozen.hook('not-a-token', { ip: '198.51.108.1' });
  const frozenUnlink = await frozen.hook(mintSet(20019), { ip: '198.51.108.2' });
  const emptyBody = await frozen.hook('', { ip: '198.51.108.3' });
  check(
    'OF37 WRITES_ENABLED=false여도 연결 해제 알림은 처리되고 계정 삭제 기록이 DB에 남음 (거부 기록은 여전히 남기지 않음), 본문 없는 요청도 카카오 규격의 400',
    frozenUnlink.status === 202 && frozen.count('SELECT count(*) AS n FROM users') === 0 && frozen.count("SELECT count(*) AS n FROM security_events WHERE type = 'account_deleted' AND detail = 'kakao:unlink_from_apps'") === 1 &&
      frozen.count("SELECT count(*) AS n FROM security_events WHERE type != 'account_deleted'") === 0 && errOf(emptyBody) === '400:invalid_request',
    `${frozenUnlink.status} users=${frozen.count('SELECT count(*) AS n FROM users')} events=${frozen.count('SELECT count(*) AS n FROM security_events')} empty=${errOf(emptyBody)}`,
  );

  // DB에 남는 값에서 카카오 회원번호를 되찾기
  resetWebhookKeysForTests();
  const plainHash = (text) => createHash('sha256').update(text).digest('hex');
  const leftovers = (target) => [...target.db.prepare('SELECT key AS value FROM rate_limits').all(), ...target.db.prepare('SELECT state_hash AS value FROM oauth_used').all()].map((row) => row.value);
  const hashedA = makeApp();
  const hashedB = makeApp();
  const sameNotice = mintSet(20020);
  const noticeAt = now();
  for (const target of [hashedA, hashedB]) {
    await target.login({ id: 20020, nickname: '번호' }, { ip: '203.0.113.168' });
    await target.hook(sameNotice, { ip: '198.51.109.1' });
  }
  const leftA = leftovers(hashedA);
  const leftB = leftovers(hashedB);
  const guesses = [plainHash('kakao:20020'), ...[-1, 0, 1].map((offset) => plainHash(`set:kakao:20020:${noticeAt + offset}`))];
  check(
    'OF38 횟수표와 처리 표식에는 회원번호의 단순 해시가 남지 않고(서버 비밀값을 섞음), 비밀값이 다른 서버끼리는 같은 값이 하나도 없음',
    leftA.length >= 4 && kakaoRows(hashedA, 20020) === 0 && !leftA.some((value) => value.includes('20020') || guesses.some((guess) => value.includes(guess.slice(0, 22)))) && !leftA.some((value) => leftB.includes(value)),
    `${leftA.length} rows / shared=${leftA.filter((value) => leftB.includes(value)).length}`,
  );

  // ----- 고친 뒤의 재검증(3차)에서 나온 것 -----

  // 보안 기록은 종류마다 하루 40건까지만 DB에 남습니다(테스트 전체가 같은 횟수표를 씁니다). 기록을 세는 검사는 새 날에서 시작합니다.
  const nextDay = () => advance(86400 - (now() % 86400) + 3 * 3600);
  const sleepReal = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  // 알림 처리가 "지울 대상 조회"를 마친 바로 뒤, 삭제를 실행하기 전에 action을 끼워 넣습니다.
  const afterLookup = (target, action) => {
    const realPrepare = target.env.DB.prepare;
    let done = false;
    target.env.DB.prepare = (sqlText) => {
      const statement = realPrepare(sqlText);
      if (done || !sqlText.includes('FROM identities i WHERE')) return statement;
      return {
        ...statement,
        bind: (...args) => {
          const bound = statement.bind(...args);
          return {
            ...bound,
            first: async () => {
              const row = await bound.first();
              if (!done) {
                done = true;
                await action();
              }
              return row;
            },
          };
        },
      };
    };
    return () => {
      target.env.DB.prepare = realPrepare;
    };
  };

  // 연결 버튼으로 다시 확인한 로그인, 새로 연결한 로그인, 표식이 남아 있는 기간, 삭제가 한 번 실패했을 때
  nextDay();
  resetWebhookKeysForTests();
  const later = makeApp();
  // (1) 이미 연결된 카카오 로그인을 연결 버튼으로 다시 확인: 그보다 앞선 알림은 건드리지 않음
  const recheck = { id: 20021, nickname: '다시 확인' };
  const recheckSession = await later.login(recheck, { ip: '203.0.113.170' });
  advance(120);
  const beforeRecheck = mintSet(20021);
  advance(60);
  const rechecked = await later.login(recheck, { cookies: recheckSession.cookies, ip: '203.0.113.170', query: '?link=1' });
  await later.hook(beforeRecheck, { ip: '198.51.104.3' });
  const keptRecheck = kakaoRows(later, 20021);
  // (2) 구글로 가입한 계정에 카카오를 새로 연결: 연결보다 앞선 알림은 떼지 않고 로그아웃시키지도 않음
  const googleOwner = await later.login({ id: 930021 }, { ip: '203.0.113.171', provider: 'google' });
  advance(120);
  const beforeLink = mintSet(20022);
  advance(60);
  const newlyLinked = await later.login({ id: 20022, nickname: '새 연결' }, { cookies: googleOwner.cookies, ip: '203.0.113.171', query: '?link=1' });
  await later.hook(beforeLink, { ip: '198.51.104.3' });
  const keptLink = kakaoRows(later, 20022);
  const ownerStillIn = (await later.request('GET', '/api/me', { cookies: googleOwner.cookies, ip: '203.0.113.171' })).data.data.user !== null;
  // (3) 처리한 알림의 표식은 그 알림을 받아 주는 동안(하루) 남아 있어야 함: 정리 작업 뒤에 다시 와도 지우지 못함.
  //     같은 일을 카카오가 더 늦은 발급 시각으로 다시 서명해 보내면, 표식도 그 토큰을 받아 주는 동안 남아 있어야 함.
  const lasting = { id: 20023, nickname: '오래 기억' };
  await later.login(lasting, { ip: '203.0.113.172' });
  const unlinkedAt = now();
  const handledOnce = mintSet(20023);
  await later.hook(handledOnce, { ip: '198.51.104.3' });
  const goneLasting = kakaoRows(later, 20023);
  await later.login(lasting, { ip: '203.0.113.172' });
  advance(23 * 3600);
  await later.runScheduled();
  const lateReplay = await later.hook(handledOnce, { ip: '198.51.104.3' });
  const keptLasting = kakaoRows(later, 20023);
  const resigned = mintSet(20023, { claims: { toe: unlinkedAt } });
  await later.hook(resigned, { ip: '198.51.104.3' });
  advance(23 * 3600);
  await later.runScheduled();
  await later.hook(resigned, { ip: '198.51.104.3' });
  const keptResigned = kakaoRows(later, 20023);
  // (4) 삭제 묶음이 한 번 실패: 표식도 남지 않아야 하고, 카카오가 다시 보내면 그때 지워야 함
  await later.login({ id: 20024, nickname: '한 번 실패' }, { ip: '203.0.113.173' });
  const retried = mintSet(20024);
  const realBatch = later.env.DB.batch;
  later.env.DB.batch = (list) => realBatch([...list, later.env.DB.prepare('INSERT INTO no_such_table VALUES (1)')]);
  const quietError = console.error;
  console.error = () => {};
  const firstTry = await later.hook(retried, { ip: '198.51.104.3' });
  console.error = quietError;
  later.env.DB.batch = realBatch;
  const keptAfterFailure = kakaoRows(later, 20024);
  const secondTry = await later.hook(retried, { ip: '198.51.104.3' });
  const goneAfterRetry = kakaoRows(later, 20024);
  // (5) 확인 시각이 비어 있는(0) 행: 이 기능을 배포하는 사이에 예전 코드가 만든 행. 만든 시각을 대신 써야 함
  await later.login({ id: 20028, nickname: '예전 행' }, { ip: '203.0.113.174' });
  later.db.prepare("UPDATE identities SET seen_at = 0 WHERE provider_uid = '20028'").run();
  await later.hook(mintSet(20028, { at: now() - 3600 }), { ip: '198.51.104.3' });
  const keptLegacy = kakaoRows(later, 20028);
  check(
    'OF39 연결 버튼으로 다시 확인한 로그인·새로 연결한 로그인은 그보다 앞선 알림에 지워지지 않고, 처리한 알림은 정리 작업을 거쳐 23시간 뒤에(다시 서명해 보낸 것은 46시간 뒤에) 와도 무시되며, 삭제가 실패하면 재전송 때 다시 처리되고, 확인 시각이 비어 있는 행은 만든 시각으로 판단함',
    rechecked.callback.location === '/account' && newlyLinked.callback.location === '/account' && lateReplay.status === 202 && firstTry.status === 500 && secondTry.status === 202 &&
      [keptRecheck, keptLink, goneLasting, keptLasting, keptResigned, keptAfterFailure, goneAfterRetry, keptLegacy].join() === '1,1,0,1,1,1,0,1' && ownerStillIn && skippedRows(later, 'changed') === 0,
    `${rechecked.callback.location} ${newlyLinked.callback.location} ${lateReplay.status} ${firstTry.status}/${secondTry.status} ${[keptRecheck, keptLink, goneLasting, keptLasting, keptResigned, keptAfterFailure, goneAfterRetry, keptLegacy].join()} in=${ownerStillIn}`,
  );

  // 알림 처리와 로그인이 겹칠 때: 카카오에서 다시 동의하고 돌아온 사람의 계정이 그 틈에 지워지면 안 됨
  nextDay();
  resetWebhookKeysForTests();
  const race = makeApp();
  // (1) 알림 처리의 조회와 삭제 사이에 그 사람의 로그인이 끝남
  const racer = { id: 20025, nickname: '틈새' };
  const racerFirst = await race.login(racer, { ip: '203.0.113.180' });
  await race.write(racerFirst.cookies, 'POST', '/api/guestbook', { body: '틈새의 글', turnstile: 'good-token' }, '203.0.113.180');
  advance(3600);
  const delayedNotice = mintSet(20025); // 카카오에서 연결을 끊음. 알림은 늦게 도착
  advance(600);
  let between = null;
  let restoreLookup = afterLookup(race, async () => {
    between = await race.login(racer, { ip: '203.0.113.180' });
  });
  const racedHook = await race.hook(delayedNotice, { ip: '198.51.104.4' });
  restoreLookup();
  const racerMe = await race.request('GET', '/api/me', { cookies: between.cookies, ip: '203.0.113.180' });
  const racerLeft = [kakaoRows(race, 20025), race.count('SELECT count(*) AS n FROM guestbook')];
  // (2) 돌아온 사람의 로그인이 세션을 만들기 직전에 알림이 통째로 처리됨
  const racerTwo = { id: 20026, nickname: '직전' };
  await race.login(racerTwo, { ip: '203.0.113.181' });
  advance(3600);
  const delayedTwo = mintSet(20026);
  advance(600);
  let justBefore = null;
  let sessionComing = false;
  const racePrepare = race.env.DB.prepare;
  const raceBatch = race.env.DB.batch;
  race.env.DB.prepare = (sqlText) => {
    if (sqlText.startsWith('INSERT INTO sessions')) sessionComing = true;
    return racePrepare(sqlText);
  };
  race.env.DB.batch = async (list) => {
    if (sessionComing && !justBefore) {
      justBefore = {};
      justBefore = await race.hook(delayedTwo, { ip: '198.51.104.4' });
    }
    return raceBatch(list);
  };
  const returned = await race.login(racerTwo, { ip: '203.0.113.181' });
  race.env.DB.prepare = racePrepare;
  race.env.DB.batch = raceBatch;
  // (3) 같은 알림이 동시에 두 번 처리됨: 삭제는 한 번, 삭제 기록도 한 번
  await race.login({ id: 20027, nickname: '두 통' }, { ip: '203.0.113.182' });
  const doubled = mintSet(20027);
  let inner = null;
  restoreLookup = afterLookup(race, async () => {
    inner = await race.hook(doubled, { ip: '198.51.104.5' });
  });
  const outer = await race.hook(doubled, { ip: '198.51.104.4' });
  restoreLookup();
  const deletedRecords = race.count("SELECT count(*) AS n FROM security_events WHERE type = 'account_deleted'");
  // (4) 카카오를 나중에 덧붙인 계정: 조회와 삭제 사이에 카카오 로그인이 끝남. 카카오 로그인도, 방금 만든 세션도 그대로여야 함
  const googleRacer = await race.login({ id: 930029 }, { ip: '203.0.113.188', provider: 'google' });
  const linkedRacer = { id: 20029, nickname: '덧붙인 쪽' };
  await race.login(linkedRacer, { cookies: googleRacer.cookies, ip: '203.0.113.188', query: '?link=1' });
  advance(3600);
  const delayedLinked = mintSet(20029);
  advance(600);
  let linkedBetween = null;
  restoreLookup = afterLookup(race, async () => {
    linkedBetween = await race.login(linkedRacer, { ip: '203.0.113.188' });
  });
  const linkedHook = await race.hook(delayedLinked, { ip: '198.51.104.4' });
  restoreLookup();
  const linkedMe = await race.request('GET', '/api/me', { cookies: linkedBetween.cookies, ip: '203.0.113.188' });
  const linkedResult = `${linkedHook.status} ${linkedBetween?.callback.location} kakao=${kakaoRows(race, 20029)} in=${linkedMe.data.data.user !== null}`;
  check(
    'OF40 알림 처리의 조회와 삭제 사이에 끝난 로그인, 세션을 만들기 직전에 처리된 알림은 돌아온 사람의 계정을 지우지 못하고(로그인도 정상), 같은 알림이 동시에 두 번 처리돼도 삭제 기록은 한 번',
    racedHook.status === 202 && between?.callback.location === '/' && racerMe.data.data.user?.nickname === '틈새' && racerLeft.join() === '1,1' && skippedRows(race, 'changed') === 3 &&
      justBefore?.status === 202 && returned.callback.location === '/' && kakaoRows(race, 20026) === 1 && skippedRows(race, 'stale') === 1 &&
      inner?.status === 202 && outer.status === 202 && kakaoRows(race, 20027) === 0 && deletedRecords === 1 &&
      linkedResult === '202 / kakao=1 in=true',
    `${racedHook.status} ${between?.callback.location} left=${racerLeft.join()} changed=${skippedRows(race, 'changed')} | ${justBefore?.status} ${returned.callback.location} kept=${kakaoRows(race, 20026)} stale=${skippedRows(race, 'stale')} | ${inner?.status}/${outer.status} deleted=${deletedRecords} | ${linkedResult}`,
  );

  // 카카오가 서명한 알림을 거부했을 때의 기록이 쓰레기 요청에 묻히지 않음
  nextDay();
  resetWebhookKeysForTests();
  const noisy = makeApp();
  await noisy.login({ id: 20030, nickname: '기록 확인' }, { ip: '203.0.113.183' });
  const brandNewKey = await noisy.hook(mintSet(20030, { key: nextHookKeys.privateKey, header: { kid: 'brand-new' } }), { ip: '198.51.110.2' });
  const unknownKeyRows = noisy.count("SELECT count(*) AS n FROM security_events WHERE type = 'webhook_rejected' AND detail = 'kakao:unknown_key'");
  // 한 주소에서 1분에 10개씩 4분: 서명 확인 전 거부 기록(webhook_rejected)의 하루치 한도를 다 씀
  for (let minute = 0; minute < 4; minute += 1) {
    advance(60);
    for (let i = 0; i < 10; i += 1) await noisy.hook('junk', { ip: '198.51.110.1' });
  }
  const rejectedRows = noisy.count("SELECT count(*) AS n FROM security_events WHERE type = 'webhook_rejected'");
  advance(6 * 3600);
  const oddShape = await noisy.hook(mintSet(20030, { claims: { events: [] } }), { ip: '198.51.110.2' });
  const wrongClock = await noisy.hook(mintSet(20030, { at: now() * 1000 }), { ip: '198.51.110.2' });
  const expiredRows = noisy.count("SELECT count(*) AS n FROM security_events WHERE type = 'webhook_expired' AND detail = 'kakao:bad_time' AND ip_hash IS NOT NULL");
  // 오래전에 받아 둔 진짜 토큰 하나를 1분에 10개씩 4분 동안 되풀이해 보내도, 그 뒤의 "처리하지 않은 알림" 기록은 남아야 함
  const oldGenuine = mintSet(20030, { at: now() - 30 * 86400 });
  for (let minute = 0; minute < 4; minute += 1) {
    advance(60);
    for (let i = 0; i < 10; i += 1) await noisy.hook(oldGenuine, { ip: '198.51.110.4' });
  }
  advance(60);
  await noisy.hook(mintSet(20030, { at: now() - 12 * 3600 }), { ip: '198.51.110.2' }); // 가입(6시간쯤 전)보다 앞선 일
  await noisy.hook(mintSet(88880001), { ip: '198.51.110.2' });
  const keptSkips = skippedRows(noisy, 'stale') + skippedRows(noisy, 'no_account');
  // 같은 "없는 사용자" 알림이 되풀이해 와도 표식은 한 번만 씀
  const replayBase = noisy.rowsWritten() - noisy.count('SELECT count(*) AS n FROM security_events');
  const sameNobody = mintSet(88880002);
  for (let i = 0; i < 5; i += 1) await noisy.hook(sameNobody, { ip: '198.51.110.2' });
  const replayWrites = noisy.rowsWritten() - noisy.count('SELECT count(*) AS n FROM security_events') - replayBase;
  const fillerEvents = {};
  for (let i = 0; i < 10; i += 1) fillerEvents[`https://schemas.openid.net/secevent/risc/event-type/filler-${String.fromCharCode(97 + i)}`] = { subject: subjectOf(20030) };
  const manyOthers = await noisy.hook(mintSet(20030, { claims: { events: fillerEvents } }), { ip: '198.51.110.2' });
  // 글쓰기 긴급 차단 중에도 연결·해제 기록은 남음
  const shut = makeApp({ WRITES_ENABLED: 'false' });
  const shutOwner = await shut.login({ id: 930031 }, { ip: '203.0.113.184', provider: 'google' });
  await shut.login({ id: 20033, nickname: '차단 중 연결' }, { cookies: shutOwner.cookies, ip: '203.0.113.184', query: '?link=1' });
  advance(10);
  await shut.hook(mintSet(20033), { ip: '198.51.110.3' });
  const shutTypes = shut.db.prepare('SELECT type FROM security_events ORDER BY at, type').all().map((row) => row.type).join();
  check(
    'OF41 쓰레기 요청으로 거부 기록의 하루치 한도를 채운 뒤에도 카카오가 서명했지만 거부한 알림(이벤트 목록이 이상함·시각이 이상함)은 따로 기록되고, 오래된 진짜 토큰을 40번 되풀이해 보내도 처리하지 않은 알림의 기록은 남으며, 같은 알림의 반복은 DB에 한 번만 쓰고, 다른 이벤트는 토큰 하나에 8개까지만 기록되고, 긴급 차단 중에도 연결·해제 기록이 남음',
    brandNewKey.status === 503 && unknownKeyRows === 1 && rejectedRows === 40 && errOf(oddShape) === '400:invalid_request' && errOf(wrongClock) === '400:invalid_request' && manyOthers.status === 202 &&
      skippedRows(noisy, 'no_events') === 1 && expiredRows === 1 && keptSkips === 2 && replayWrites === 1 && noisy.count("SELECT count(*) AS n FROM security_events WHERE type = 'webhook_event'") === 8 && kakaoRows(noisy, 20030) === 1 &&
      shutTypes === 'identity_linked,identity_unlinked',
    `${brandNewKey.status} unknown=${unknownKeyRows} rejected=${rejectedRows} ${errOf(oddShape)} ${errOf(wrongClock)} no_events=${skippedRows(noisy, 'no_events')} expired=${expiredRows} keptSkips=${keptSkips} replayWrites=${replayWrites} events=${noisy.count("SELECT count(*) AS n FROM security_events WHERE type = 'webhook_event'")} shut=${shutTypes}`,
  );

  // 공개키 받아 오기: 요청을 보내자마자 끊기, 응답 없이 붙잡고 있는 키 주소, 다시 받는 간격
  nextDay();
  resetWebhookKeysForTests();
  const hung = makeApp();
  await hung.login({ id: 20031, nickname: '끊긴 요청' }, { ip: '203.0.113.185' });
  hung.provider.jwksHangUp = true;
  const hangUp = await hung.hook(mintSet(20031, { key: strangerKeys.privateKey, header: { kid: 'no-such-key' } }), { ip: '198.51.111.1' });
  const afterHangUp = await hung.hook(mintSet(20031), { ip: '198.51.111.2' });
  const hungResult = `${hangUp.status}/${afterHangUp.status} left=${kakaoRows(hung, 20031)} calls=${hung.provider.jwksCalls}`;
  // 받은 지 1시간이 넘은(하루는 안 된) 목록에 키가 있는데 키 주소가 2.2초 동안 답하지 않음
  resetWebhookKeysForTests();
  const slow = makeApp();
  await slow.hook(mintSet(74000), { ip: '198.51.111.3' });
  await slow.login({ id: 20032, nickname: '느린 주소' }, { ip: '203.0.113.186' });
  await slow.login({ id: 20034, nickname: '기다리는 쪽' }, { ip: '203.0.113.187' });
  advance(3700);
  slow.provider.jwksDelay = 2200;
  const alone = await slow.hook(mintSet(20032), { ip: '198.51.111.4' });
  // 가짜 요청이 받아 오기를 시작한 직후에 도착한 진짜 알림
  advance(3700);
  const [, behind] = await Promise.all([
    slow.hook(mintSet(20034, { key: strangerKeys.privateKey, header: { kid: 'no-such-key' } }), { ip: '198.51.111.5' }),
    sleepReal(100).then(() => slow.hook(mintSet(20034), { ip: '198.51.111.6' })),
  ]);
  const slowResult = `${alone.status}:${alone.ms}ms ${behind.status}:${behind.ms}ms left=${kakaoRows(slow, 20032)}${kakaoRows(slow, 20034)}`;
  // 다시 받는 간격: 성공한 뒤 60초, 실패한 뒤 30초에 한 번까지
  resetWebhookKeysForTests();
  advance(120);
  const paced = makeApp();
  const unknownKid = (i) => paced.hook(mintSet(5, { key: strangerKeys.privateKey, header: { kid: `rot-${i}` } }), { ip: `198.51.112.${i + 1}` });
  const fetches = [];
  await paced.hook(mintSet(1), { ip: '198.51.112.200' });
  fetches.push(paced.provider.jwksCalls);
  for (const [wait, down] of [[31, false], [30, false], [61, true], [6, true], [25, true]]) {
    advance(wait);
    paced.provider.jwksDown = down;
    await unknownKid(fetches.length);
    fetches.push(paced.provider.jwksCalls);
  }
  check(
    'OF42 공개키를 받아 오게 만든 요청이 곧바로 끊겨도 받아 오기는 끝까지 가고(다음 진짜 알림은 처리됨), 키 주소가 응답 없이 붙잡고 있어도 가지고 있던 키로 1.5초 안에 처리하며, 다시 받는 것은 성공 뒤 60초·실패 뒤 30초에 한 번',
    hangUp.status === 503 && afterHangUp.status === 202 && kakaoRows(hung, 20031) === 0 && hung.provider.jwksCalls === 1 &&
      alone.status === 202 && alone.ms < 1500 && behind.status === 202 && behind.ms < 1500 && kakaoRows(slow, 20032) === 0 && kakaoRows(slow, 20034) === 0 && fetches.join() === '1,1,2,3,3,4',
    `${hungResult} | ${slowResult} | fetches=${fetches.join()}`,
  );

  // ----- 주인 계정의 받은 편지함 (/api/inbox) -----
  // 주인 표시는 관리자 화면에서만 할 수 있으므로, 여기서는 DB에 직접 표시해 둡니다.
  const makeOwner = (app, uid) => app.db.prepare("UPDATE users SET is_owner = 1 WHERE id = (SELECT user_id FROM identities WHERE provider = 'kakao' AND provider_uid = ?)").run(String(uid));
  const post = makeApp();
  const friend = await post.login({ id: 30001, nickname: '친구' }, { ip: '203.0.113.60' });
  const sentLetter = await post.write(friend.cookies, 'POST', '/api/letters', { title: '안부', body: '편지함 비밀 본문', turnstile: 'good-token' }, '203.0.113.60');
  const sentId = sentLetter.data?.data?.id;
  const reader = await post.login({ id: 30002, nickname: '받는이' }, { ip: '203.0.113.61' });
  const beforeOwner = await post.request('GET', `/api/inbox/${sentId}`, { cookies: reader.cookies, ip: '203.0.113.61' });
  makeOwner(post, 30002);
  const readFresh = await post.request('GET', `/api/inbox/${sentId}`, { cookies: reader.cookies, ip: '203.0.113.61' });
  advance(3540);
  const at59 = await post.request('GET', '/api/inbox', { cookies: reader.cookies, ip: '203.0.113.61' });
  advance(120);
  const at61 = [
    await post.request('GET', '/api/inbox', { cookies: reader.cookies, ip: '203.0.113.61' }),
    await post.request('GET', `/api/inbox/${sentId}`, { cookies: reader.cookies, ip: '203.0.113.61' }),
    await post.write(reader.cookies, 'POST', `/api/inbox/${sentId}/read`, {}, '203.0.113.61'),
  ];
  const readMark = post.count('SELECT count(*) AS n FROM letters WHERE read_at IS NOT NULL');
  // 다시 로그인하면(같은 브라우저, 같은 계정) 새 세션이 만들어져 다시 열립니다.
  const loggedAgain = await post.login({ id: 30002, nickname: '받는이' }, { cookies: reader.cookies, ip: '203.0.113.61', query: '?next=/inbox' });
  const afterRelogin = await post.request('GET', `/api/inbox/${sentId}`, { cookies: reader.cookies, ip: '203.0.113.61' });
  check(
    'OF43 받은 편지함은 주인 계정이 로그인한 지 1시간 안에만 열림: 59분에는 열리고 61분에는 닫히며(읽음 표시도 안 됨), 다시 로그인하면 편지함으로 돌아와 열림',
    sentLetter.status === 201 && beforeOwner.status === 403 && beforeOwner.data?.error === 'forbidden' && readFresh.status === 200 && readFresh.data.data.body === '편지함 비밀 본문' && at59.status === 200 &&
      at61.every((r) => r.status === 403 && r.data?.error === 'inbox_relogin' && !r.text.includes('비밀')) && readMark === 0 && loggedAgain.callback.location === '/inbox' && afterRelogin.status === 200,
    `${beforeOwner.status}/${readFresh.status}/${at59.status}/${at61.map((r) => `${r.status} ${r.data?.error}`).join(',')}/read=${readMark}/${loggedAgain.callback.location}/${afterRelogin.status}`,
  );

  // 끄는 스위치: 꺼 두면 주인 계정에게도 이 길이 없는 것처럼 답하고, DB도 읽지 않습니다.
  const inboxOff = makeApp({ OWNER_INBOX_ENABLED: 'false' });
  const offFriend = await inboxOff.login({ id: 30011, nickname: '친구' }, { ip: '203.0.113.62' });
  const offLetter = await inboxOff.write(offFriend.cookies, 'POST', '/api/letters', { title: '안부', body: '꺼진 편지함 비밀', turnstile: 'good-token' }, '203.0.113.62');
  const offOwner = await inboxOff.login({ id: 30012, nickname: '받는이' }, { ip: '203.0.113.63' });
  makeOwner(inboxOff, 30012);
  const statementsBefore = inboxOff.statements();
  const offReads = [
    await inboxOff.request('GET', '/api/inbox', { cookies: offOwner.cookies, ip: '203.0.113.63' }),
    await inboxOff.request('GET', `/api/inbox/${offLetter.data?.data?.id}`, { cookies: offOwner.cookies, ip: '203.0.113.63' }),
    await inboxOff.request('POST', `/api/inbox/${offLetter.data?.data?.id}/read`, { cookies: offOwner.cookies, ip: '203.0.113.63', json: {} }),
  ];
  const statementsAfter = inboxOff.statements();
  const offMe = await inboxOff.request('GET', '/api/me', { cookies: offOwner.cookies, ip: '203.0.113.63' });
  // 설정값이 아예 없을 때(오타·삭제)도 닫힌 쪽으로 동작합니다.
  const inboxUnset = makeApp({ OWNER_INBOX_ENABLED: undefined });
  const unsetOwner = await inboxUnset.login({ id: 30021, nickname: '받는이' }, { ip: '203.0.113.64' });
  makeOwner(inboxUnset, 30021);
  const unsetRead = await inboxUnset.request('GET', '/api/inbox', { cookies: unsetOwner.cookies, ip: '203.0.113.64' });
  check(
    'OF44 OWNER_INBOX_ENABLED=false(또는 값 없음): 주인 계정에게도 편지함 주소가 없는 것처럼 404, DB를 읽지 않음. 로그인 상태와 다른 기능은 그대로',
    offLetter.status === 201 && offReads.every((r) => r.status === 404 && !r.text.includes('비밀')) && statementsAfter === statementsBefore && offMe.data?.data?.user?.owner === true && unsetRead.status === 404,
    `${offReads.map((r) => r.status).join(',')} sql +${statementsAfter - statementsBefore} / ${unsetRead.status}`,
  );
} catch (error) {
  failed += 1;
  console.error('테스트 실행 오류:', error);
}

console.log(`\n${passed}개 통과, ${failed}개 실패`);
process.exit(failed === 0 ? 0 : 1);
