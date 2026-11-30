// 서버 없이 돌리는 모의 공격 테스트. 사용: node tests/offline-attack.mjs  (Node 22.13 이상)
// Worker 코드(src/index.js)를 그대로 불러와, 메모리 안의 SQLite와 가짜 로그인 서비스에 연결해 실행합니다.
// 떠 있는 개발 서버로는 확인할 수 없는 것을 봅니다:
//  - 실서비스 설정(APP_ORIGIN이 https)일 때의 동작
//  - 긴급 차단 스위치(LOGINS_ENABLED, WRITES_ENABLED, SIGNUPS_ENABLED)
//  - 시간이 흘러야 드러나는 것(하루 기록 상한, 시간 칸 경계, 정리 작업)
//  - 요청이 DB에 쓴 행 수
// 바깥으로 나가는 요청은 없습니다(fetch를 가짜로 바꿔 둡니다).
import { randomBytes } from 'node:crypto';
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
  const exec = (sqlText, args) => {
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
  return { db, DB, rowsWritten: () => rowsWritten };
}

/* ---------- Worker 한 벌 ---------- */

function makeApp(overrides = {}) {
  const { db, DB, rowsWritten } = makeDb();
  const env = {
    APP_ORIGIN: 'https://wonnyoi.com',
    WRITES_ENABLED: 'true',
    SIGNUPS_ENABLED: 'true',
    LOGINS_ENABLED: 'true',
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
  const provider = { kakaoUser: { id: 1, nickname: 'offline' }, googleUser: { id: 1 }, googleNonce: '', outbound: [] };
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
    throw new Error(`offline: 바깥으로 나가려는 요청을 막음 ${url}`);
  };
  const pending = [];
  const ctx = { waitUntil: (promise) => pending.push(promise) };

  async function request(method, path, { cookies = {}, headers = {}, json, ip = '203.0.113.5' } = {}) {
    const sent = new Headers({ 'cf-connecting-ip': ip, ...headers });
    const cookieLine = Object.entries(cookies).map(([key, value]) => `${key}=${value}`).join('; ');
    if (cookieLine) sent.set('cookie', cookieLine);
    if (method !== 'GET' && !sent.has('origin')) sent.set('origin', env.APP_ORIGIN);
    let body;
    if (json !== undefined) {
      body = JSON.stringify(json);
      sent.set('content-type', 'application/json');
      sent.set('content-length', String(Buffer.byteLength(body)));
    }
    const realFetch = globalThis.fetch;
    globalThis.fetch = fakeFetch;
    try {
      const response = await worker.fetch(new Request(env.APP_ORIGIN + path, { method, headers: sent, body }), env, ctx);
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
      return { status: response.status, location: response.headers.get('location'), text, data, setCookie };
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
  return { env, db, request, login, write, count, rowsWritten, provider, runScheduled };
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
  const later = (await edge.write(edgeUser.cookies, 'POST', '/api/guestbook', { body: '5분 뒤', turnstile: 'good-token' }, '203.0.113.20')).status;
  check('OF7 시간 칸 경계에서 한도의 두 배를 쓰지 못함 (직후엔 거부, 시간이 지나면 허용)', beforeEdge.every((status) => status === 201) && rightAfter === 429 && later === 201, `${beforeEdge.join(',')} / ${rightAfter} / ${later}`);

  // 거부 기록은 종류별 하루 40건까지만 DB에 남음
  const noisy = makeApp();
  for (let minute = 0; minute < 30; minute += 1) {
    for (let i = 0; i < 20; i += 1) await noisy.request('POST', '/api/guestbook', { ip: `203.0.113.${30 + (minute % 5)}`, headers: { origin: 'https://evil.example' }, json: { body: 'x' } });
    advance(60);
  }
  const noisyRows = noisy.count("SELECT count(*) AS n FROM security_events WHERE type = 'csrf_rejected'");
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
} catch (error) {
  failed += 1;
  console.error('테스트 실행 오류:', error);
}

console.log(`\n${passed}개 통과, ${failed}개 실패`);
process.exit(failed === 0 ? 0 : 1);
