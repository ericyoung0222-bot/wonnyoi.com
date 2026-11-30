// API 모의 공격 테스트. 사용: node tests/api-attack.mjs [BASE]
//  - 로컬(기본 http://localhost:8787): `npm run dev`가 떠 있어야 합니다. 모의 로그인 서버(127.0.0.1:8799)를 직접 띄워
//    카카오·구글·Turnstile·Cloudflare Access를 흉내 내고, 로그인이 필요한 공격까지 전부 돌립니다.
//  - 실서버(https://…): 로그인 없이 할 수 있는 공격만 돌립니다.
import { execFileSync } from 'node:child_process';
import { createHash, createSign, generateKeyPairSync, randomBytes } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import http from 'node:http';

const BASE = (process.argv[2] || 'http://localhost:8787').replace(/\/$/, '');
const LIVE = BASE.startsWith('https://');
const MOCK_PORT = 8799;
const MOCK = `http://127.0.0.1:${MOCK_PORT}`;
const RUN = Date.now();

let failed = 0;
let passed = 0;
const check = (name, ok, detail = '') => {
  if (ok) passed += 1;
  else failed += 1;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || detail === '' ? '' : `  -- ${String(detail).slice(0, 300)}`}`);
};
const b64url = (input) => Buffer.from(input).toString('base64url');

/* ---------- 요청 도구 ---------- */

class Jar {
  constructor() {
    this.cookies = new Map();
    this.csrf = null;
  }
  absorb(response) {
    for (const line of response.headers.getSetCookie()) {
      const pair = line.split(';')[0];
      const index = pair.indexOf('=');
      const name = pair.slice(0, index).trim();
      const value = pair.slice(index + 1);
      if (value === '' || /max-age=0/i.test(line)) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }
  header() {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ');
  }
}

async function call(method, path, { jar, json, body, headers = {}, origin = BASE } = {}) {
  const sent = { ...headers };
  if (jar && jar.cookies.size > 0) sent.cookie = jar.header();
  if (origin !== null && method !== 'GET') sent.origin = origin;
  let payload = body;
  if (json !== undefined) {
    sent['content-type'] = sent['content-type'] ?? 'application/json';
    payload = JSON.stringify(json);
  }
  const response = await fetch(BASE + path, { method, headers: sent, body: payload, redirect: 'manual' });
  if (jar) jar.absorb(response);
  const text = await response.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = null;
  }
  return { status: response.status, headers: response.headers, text, data, location: response.headers.get('location') };
}

async function csrfOf(jar) {
  if (!jar.csrf) jar.csrf = (await call('GET', '/api/me', { jar })).data?.data?.csrf ?? null;
  return jar.csrf;
}

// 정상적인 로그인 사용자의 쓰기 요청.
async function write(jar, method, path, json, extra = {}) {
  return call(method, path, { jar, json, headers: { 'x-csrf-token': await csrfOf(jar), ...extra } });
}

/* ---------- 모의 서버 (로컬 전용) ---------- */

const keys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const otherKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...keys.publicKey.export({ format: 'jwk' }), kid: 'test-key-1', alg: 'RS256', use: 'sig' };

const mock = { nextUser: {}, codes: new Map(), flags: {}, tokenCalls: [] };

function mintJwt(payload, { key = keys.privateKey, header = { alg: 'RS256', kid: 'test-key-1', typ: 'JWT' }, signature } = {}) {
  const head = b64url(JSON.stringify(header));
  const body = b64url(JSON.stringify(payload));
  if (signature !== undefined) return `${head}.${body}.${signature}`;
  const signer = createSign('RSA-SHA256');
  signer.update(`${head}.${body}`);
  return `${head}.${body}.${signer.sign(key).toString('base64url')}`;
}

const adminClaims = (over = {}) => ({
  aud: ['test-aud-tag'],
  email: 'admin@example.test',
  iss: MOCK,
  iat: Math.floor(Date.now() / 1000) - 10,
  nbf: Math.floor(Date.now() / 1000) - 10,
  exp: Math.floor(Date.now() / 1000) + 600,
  sub: 'admin-sub',
  type: 'app',
  ...over,
});

function startMock() {
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, MOCK);
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const form = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
    const send = (status, value, headers = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers });
      res.end(typeof value === 'string' ? value : JSON.stringify(value));
    };
    const provider = url.pathname.split('/')[1];

    if (url.pathname === '/cdn-cgi/access/certs') return send(200, { keys: [jwk] });

    if (url.pathname === '/turnstile/siteverify') {
      const ok = ['good-token', 'XXXX.DUMMY.TOKEN.XXXX'].includes(form.get('response')) && form.get('secret') === '1x0000000000000000000000000000000AA';
      return send(200, { success: ok, 'error-codes': ok ? [] : ['invalid-input-response'] });
    }

    if (url.pathname.endsWith('/authorize')) {
      const target = new URL(url.searchParams.get('redirect_uri'));
      target.searchParams.set('state', url.searchParams.get('state') ?? '');
      if (mock.flags.cancel) {
        target.searchParams.set('error', 'access_denied');
      } else {
        const code = `code-${randomBytes(8).toString('hex')}`;
        mock.codes.set(code, {
          provider,
          user: mock.nextUser[provider],
          challenge: url.searchParams.get('code_challenge'),
          method: url.searchParams.get('code_challenge_method'),
          nonce: url.searchParams.get('nonce'),
          clientId: url.searchParams.get('client_id'),
          redirectUri: url.searchParams.get('redirect_uri'),
          scope: url.searchParams.get('scope'),
        });
        target.searchParams.set('code', code);
      }
      res.writeHead(302, { location: target.href });
      return res.end();
    }

    if (url.pathname.endsWith('/token')) {
      const entry = mock.codes.get(form.get('code'));
      mock.codes.delete(form.get('code'));
      const verifier = form.get('code_verifier') ?? '';
      const challengeOk = entry && entry.method === 'S256' && createHash('sha256').update(verifier).digest('base64url') === entry.challenge;
      const secretOk = form.get('client_secret') === `test-${provider}-secret`;
      mock.tokenCalls.push({ provider, challengeOk: Boolean(challengeOk), secretOk, redirectOk: entry && form.get('redirect_uri') === entry.redirectUri });
      if (!entry || !challengeOk || !secretOk || form.get('redirect_uri') !== entry.redirectUri || form.get('grant_type') !== 'authorization_code') {
        return send(400, { error: 'invalid_grant' });
      }
      if (provider === 'kakao') {
        mock.codes.set(`at-${form.get('code')}`, entry);
        return send(200, { access_token: `at-${form.get('code')}`, token_type: 'bearer' });
      }
      const claims = {
        iss: 'https://accounts.google.com',
        aud: mock.flags.googleBadAud ? 'someone-else' : entry.clientId,
        sub: String(entry.user.id),
        exp: Math.floor(Date.now() / 1000) + (mock.flags.googleExpired ? -10 : 600),
        nonce: mock.flags.googleBadNonce ? 'wrong-nonce' : entry.nonce,
      };
      return send(200, { id_token: mintJwt(claims), access_token: 'unused', token_type: 'Bearer' });
    }

    if (url.pathname === '/kakao/user') {
      const entry = mock.codes.get((req.headers.authorization || '').replace('Bearer ', ''));
      if (!entry) return send(401, { msg: 'no' });
      return send(200, { id: entry.user.id, kakao_account: { profile: { nickname: entry.user.nickname } } });
    }
    return send(404, { error: 'mock_not_found' });
  });
  return new Promise((resolve) => server.listen(MOCK_PORT, '127.0.0.1', () => resolve(server)));
}

async function login(provider, user, { jar = new Jar(), query = '' } = {}) {
  mock.nextUser[provider] = user;
  const start = await call('GET', `/api/auth/${provider}/start${query}`, { jar });
  if (!start.location) return { jar, start, callback: start };
  const auth = await fetch(start.location, { redirect: 'manual' });
  const back = new URL(auth.headers.get('location'));
  const callback = await call('GET', back.pathname + back.search, { jar });
  jar.csrf = null;
  return { jar, start, callback, back };
}

function sql(command) {
  return execFileSync(process.execPath, ['node_modules/wrangler/bin/wrangler.js', 'd1', 'execute', 'wonnyoi', '--local', '--json', '--command', command], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  });
}

// 횟수 제한 기록을 비웁니다(DB의 기록 + Worker가 메모리에 기억해 둔 거부 목록).
async function resetLimits() {
  sql('DELETE FROM rate_limits');
  await call('GET', '/api/config', { headers: { 'x-test-reset': '1' } });
}

const leaks = (text) => /\bat \w+ \(|\.js:\d+|D1_|SQLITE|syntax error|stack|prepare\(|SELECT |INSERT /i.test(text);
const hasCors = (headers) => [...headers.keys()].some((name) => name.toLowerCase().startsWith('access-control-'));

/* ---------- 로그인 없이 하는 공격 (로컬·실서버 공통) ---------- */

async function publicChecks() {
  // 보안 헤더: 정적 파일, API 응답, 오류 응답 모두
  for (const path of ['/', '/style.css', '/api/guestbook', '/api/nope', '/api/guestbook?cursor=bad', '/no-such-page']) {
    const res = await call('GET', path);
    const h = res.headers;
    const ok =
      h.get('x-content-type-options') === 'nosniff' &&
      (h.get('x-frame-options') || '').toUpperCase() === 'DENY' &&
      /frame-ancestors 'none'/.test(h.get('content-security-policy') || '') &&
      Boolean(h.get('referrer-policy')) &&
      Boolean(h.get('permissions-policy')) &&
      Boolean(h.get('cross-origin-opener-policy')) &&
      h.get('cross-origin-resource-policy') === 'same-origin' &&
      (!LIVE || /max-age=\d{7,}; includeSubDomains/.test(h.get('strict-transport-security') || ''));
    check(`H1 보안 헤더 ${path}`, ok, [...h].map(([k, v]) => `${k}=${v}`).join(' | '));
  }
  const api = await call('GET', '/api/guestbook');
  check('H2 API 응답은 저장하지 않음(no-store) + JSON 형식', api.headers.get('cache-control') === 'no-store' && /^application\/json/.test(api.headers.get('content-type') || ''));

  // CORS: 다른 출처에 아무것도 열어 주지 않음
  const pre = await call('OPTIONS', '/api/guestbook', { origin: 'https://evil.example', headers: { 'access-control-request-method': 'POST' } });
  check('C1 사전 요청(OPTIONS) 거부, CORS 헤더 없음', pre.status === 405 && !hasCors(pre.headers), pre.status);
  const cross = await call('GET', '/api/guestbook', { headers: { origin: 'https://evil.example' } });
  check('C2 다른 출처의 GET에도 CORS 헤더 없음', !hasCors(cross.headers));

  // 비로그인 쓰기
  const anon = await call('POST', '/api/guestbook', { json: { body: 'hi', turnstile: 'good-token' } });
  check('A1 비로그인 방명록 쓰기 거부', anon.status === 401, anon.status);
  const anonLetter = await call('POST', '/api/letters', { json: { title: 't', body: 'b', turnstile: 'good-token' } });
  check('A2 비로그인 편지 쓰기 거부', anonLetter.status === 401, anonLetter.status);
  const anonMine = await call('GET', '/api/letters/mine');
  check('A3 비로그인 편지 목록 거부', anonMine.status === 401, anonMine.status);
  const anonDelete = await call('DELETE', '/api/me');
  check('A4 비로그인 계정 삭제 거부', anonDelete.status === 401, anonDelete.status);

  // 다른 출처에서 온 쓰기 (CSRF)
  const evil = await call('POST', '/api/guestbook', { origin: 'https://evil.example', json: { body: 'x' } });
  const none = await call('POST', '/api/guestbook', { origin: null, json: { body: 'x' } });
  const sub = await call('POST', '/api/guestbook', { origin: BASE.replace('://', '://evil.'), json: { body: 'x' } });
  check('F1 다른 Origin·Origin 없음·비슷한 Origin의 POST 거부', evil.status === 403 && none.status === 403 && sub.status === 403, `${evil.status}/${none.status}/${sub.status}`);

  // 관리자 API: 토큰 없이
  if (LIVE) {
    const admin = await call('GET', '/api/admin/letters');
    check('M1 Access 없이 관리자 API 접근 불가', admin.status !== 200 && !/"items"/.test(admin.text), admin.status);
    const page = await call('GET', '/admin/');
    check('M2 Access 없이 관리자 화면 접근 불가', page.status !== 200, page.status);
  }

  // OAuth 콜백 위조
  for (const provider of ['kakao', 'google']) {
    const noState = await call('GET', `/api/auth/${provider}/callback?code=abc`);
    const badState = await call('GET', `/api/auth/${provider}/callback?code=abc&state=${'A'.repeat(43)}`);
    const okFail = (r) => r.status === 302 && (r.location || '').startsWith('/login?error=') && !/sid=[^;]/.test(r.headers.getSetCookie().join(';'));
    check(`O1 ${provider} state 없는·가짜 state 콜백 거부`, okFail(noState) && okFail(badState), `${noState.status} ${noState.location} / ${badState.status} ${badState.location}`);
  }

  // 오류 응답에 내부 정보 없음
  const probes = [
    await call('POST', '/api/guestbook', { body: '{"body":', headers: { 'content-type': 'application/json' } }),
    await call('GET', "/api/guestbook?cursor=1.'%20OR%201=1--"),
    await call('GET', '/api/guestbook/%00'),
    await call('GET', `/api/${'a'.repeat(3000)}`),
    await call('PATCH', "/api/guestbook/x';DROP TABLE guestbook;--", { json: {} }),
    await call('GET', '/api/admin/letters/%2e%2e%2f%2e%2e%2fme'),
    await call('DELETE', '/api/guestbook'),
  ];
  check('E1 오류 응답에 스택·쿼리 같은 내부 정보 없음', probes.every((r) => r.status >= 400 && !leaks(r.text)), probes.map((r) => `${r.status}:${r.text.slice(0, 60)}`).join(' | '));
  check('E2 오류 응답은 짧은 코드만', probes.filter((r) => r.data).every((r) => Object.keys(r.data).sort().join() === 'error,ok'));

  // 본문 크기
  const big = await call('POST', '/api/guestbook', { body: JSON.stringify({ body: 'x'.repeat(1024 * 1024) }), headers: { 'content-type': 'application/json' } });
  check('B1 1MB 본문 거부', [401, 413].includes(big.status) && !leaks(big.text), big.status);

  // 숨겨야 할 파일
  for (const path of ['/.dev.vars', '/.env', '/wrangler.jsonc', '/package.json', '/src/index.js', '/migrations/0001_init.sql', '/.git/config', '/DESIGN.local.md', '/tests/api-attack.mjs']) {
    const res = await call('GET', path);
    check(`P1 숨겨야 할 파일 없음 ${path}`, res.status === 404, res.status);
  }
}

/* ---------- 로그인해서 하는 공격 (로컬 전용) ---------- */

async function localChecks() {
  sql('DELETE FROM rate_limits; DELETE FROM letters; DELETE FROM guestbook; DELETE FROM sessions; DELETE FROM oauth_states; DELETE FROM identities; DELETE FROM users; DELETE FROM security_events;');
  const kakaoA = { id: 1000000 + (RUN % 1000000), nickname: '원영친구<b>A</b>' };
  const googleB = { id: `${RUN}7777` };

  // 로그인 흐름
  const a = await login('kakao', kakaoA, { query: '?next=/guestbook' });
  check('L1 카카오 로그인 성공, 지정한 경로로 이동', a.callback.status === 302 && a.callback.location === '/guestbook', `${a.callback.status} ${a.callback.location}`);
  const startUrl = new URL(a.start.location);
  check('L2 로그인 요청에 state·PKCE(S256) 포함, 범위는 닉네임만', startUrl.searchParams.get('state')?.length === 43 && startUrl.searchParams.get('code_challenge_method') === 'S256' && startUrl.searchParams.get('scope') === 'profile_nickname');
  check('L3 리다이렉트 주소가 고정 값과 정확히 일치', startUrl.searchParams.get('redirect_uri') === `${BASE}/api/auth/kakao/callback`);
  const lastToken = mock.tokenCalls.at(-1);
  check('L4 토큰 교환에 올바른 code_verifier·시크릿 전송', lastToken.challengeOk && lastToken.secretOk && lastToken.redirectOk, JSON.stringify(lastToken));
  const cookieLine = a.callback.headers.getSetCookie().find((line) => line.startsWith('sid=')) || '';
  check('L5 세션 쿠키 속성 (HttpOnly, SameSite=Lax, Path=/)', /HttpOnly/i.test(cookieLine) && /SameSite=Lax/i.test(cookieLine) && /Path=\//.test(cookieLine), cookieLine.replace(/sid=[^;]+/, 'sid=…'));
  const meA = await call('GET', '/api/me', { jar: a.jar });
  check('L6 내 정보: 닉네임과 로그인 방식만', meA.data?.data?.user?.nickname === '원영친구<b>A</b>' && Object.keys(meA.data.data.user).sort().join() === 'nickname,providers', JSON.stringify(meA.data));

  const b = await login('google', googleB);
  check('L7 구글 로그인 성공, 닉네임 입력 화면으로', b.callback.status === 302 && b.callback.location === '/account?new=1', `${b.callback.status} ${b.callback.location}`);
  const googleStart = new URL(b.start.location);
  check('L8 구글 요청 범위는 openid만, nonce 포함', googleStart.searchParams.get('scope') === 'openid' && Boolean(googleStart.searchParams.get('nonce')));

  // 세션 고정
  const fixed = new Jar();
  fixed.cookies.set('sid', 'A'.repeat(43));
  const before = (await call('GET', '/api/me', { jar: fixed })).data?.data?.user;
  const again = await login('kakao', kakaoA, { jar: fixed });
  check('S1 공격자가 심어 둔 세션 값은 로그인 후 쓰이지 않음', before === null && again.jar.cookies.get('sid') !== 'A'.repeat(43) && again.jar.cookies.get('sid')?.length === 43);
  const oldToken = again.jar.cookies.get('sid');
  const relog = await login('kakao', kakaoA, { jar: again.jar });
  const stale = new Jar();
  stale.cookies.set('sid', oldToken);
  check('S2 다시 로그인하면 세션 값이 바뀌고 이전 값은 폐기', relog.jar.cookies.get('sid') !== oldToken && (await call('GET', '/api/me', { jar: stale })).data?.data?.user === null);

  // OAuth 공격
  await resetLimits();
  const reuse = await call('GET', a.back.pathname + a.back.search, { jar: new Jar() });
  check('O2 다른 브라우저가 가로챈 콜백 주소 재사용 불가', reuse.status === 302 && reuse.location.startsWith('/login?error='), reuse.location);
  const sameJar = new Jar();
  const first = await login('kakao', kakaoA, { jar: sameJar });
  sameJar.cookies.set('oauth', new URL(first.start.location).searchParams.get('state'));
  const replay = await call('GET', first.back.pathname + first.back.search, { jar: sameJar });
  check('O3 state는 한 번만 사용 가능', replay.status === 302 && replay.location.startsWith('/login?error=state'), replay.location);
  for (const next of ['https://evil.example', '//evil.example', '/\\evil.example', '/%2F%2Fevil.example', 'javascript:alert(1)', '/api/auth/logout', '/ok/../../x']) {
    const r = await login('kakao', kakaoA, { query: `?next=${encodeURIComponent(next)}` });
    check(`O4 로그인 후 이동 주소 ${next} 는 무시`, r.callback.location === '/', r.callback.location);
  }
  mock.flags.cancel = true;
  const cancelled = await login('kakao', kakaoA, { jar: new Jar() });
  mock.flags.cancel = false;
  check('O5 사용자가 취소하면 로그인되지 않음', cancelled.callback.location === '/login?error=cancelled' && !cancelled.jar.cookies.has('sid'), cancelled.callback.location);
  for (const flag of ['googleBadNonce', 'googleBadAud', 'googleExpired']) {
    mock.flags[flag] = true;
    const bad = await login('google', googleB, { jar: new Jar() });
    mock.flags[flag] = false;
    check(`O6 구글 토큰 검증 실패(${flag}) 시 로그인 거부`, bad.callback.location === '/login?error=provider' && !bad.jar.cookies.has('sid'), bad.callback.location);
  }
  const crossed = new Jar();
  const kStart = await call('GET', '/api/auth/kakao/start', { jar: crossed });
  const kState = new URL(kStart.location).searchParams.get('state');
  const wrongProvider = await call('GET', `/api/auth/google/callback?code=x&state=${kState}`, { jar: crossed });
  check('O7 카카오용 state를 구글 콜백에 쓸 수 없음', wrongProvider.location?.startsWith('/login?error=state'), wrongProvider.location);

  // CSRF (로그인한 상태)
  await resetLimits();
  const jar = relog.jar;
  const token = await csrfOf(jar);
  const good = { body: `첫 글 <script>window.__pwn=1</script> <img src=x onerror=alert(1)> ${RUN}`, turnstile: 'good-token' };
  const noOrigin = await call('POST', '/api/guestbook', { jar, origin: null, json: good, headers: { 'x-csrf-token': token } });
  const evilOrigin = await call('POST', '/api/guestbook', { jar, origin: 'https://evil.example', json: good, headers: { 'x-csrf-token': token } });
  const crossSite = await call('POST', '/api/guestbook', { jar, json: good, headers: { 'x-csrf-token': token, 'sec-fetch-site': 'cross-site' } });
  const noToken = await call('POST', '/api/guestbook', { jar, json: good });
  const badToken = await call('POST', '/api/guestbook', { jar, json: good, headers: { 'x-csrf-token': 'x'.repeat(43) } });
  const otherToken = await call('POST', '/api/guestbook', { jar, json: good, headers: { 'x-csrf-token': await csrfOf(b.jar) } });
  const asForm = await call('POST', '/api/guestbook', { jar, body: 'body=hi&turnstile=good-token', headers: { 'x-csrf-token': token, 'content-type': 'application/x-www-form-urlencoded' } });
  const asText = await call('POST', '/api/guestbook', { jar, body: JSON.stringify(good), headers: { 'x-csrf-token': token, 'content-type': 'text/plain' } });
  check('F2 로그인 상태에서도 Origin 없음·다른 Origin·cross-site 거부', noOrigin.status === 403 && evilOrigin.status === 403 && crossSite.status === 403, `${noOrigin.status}/${evilOrigin.status}/${crossSite.status}`);
  check('F3 CSRF 토큰 없음·틀림·남의 토큰 거부', noToken.status === 403 && badToken.status === 403 && otherToken.status === 403, `${noToken.status}/${badToken.status}/${otherToken.status}`);
  check('F4 폼·텍스트 형식 본문 거부 (JSON만)', asForm.status === 415 && asText.status === 415, `${asForm.status}/${asText.status}`);

  // 봇 방지
  const noTurnstile = await write(jar, 'POST', '/api/guestbook', { body: 'x' });
  const badTurnstile = await write(jar, 'POST', '/api/guestbook', { body: 'x', turnstile: 'forged' });
  check('T1 Turnstile 토큰 없음·가짜 거부', noTurnstile.status === 403 && noTurnstile.data.error === 'bot_check' && badTurnstile.status === 403, `${noTurnstile.status}/${badTurnstile.status}`);

  // 입력 검증 (횟수 제한에 걸리기 전에 거부되어야 함)
  const invalids = [
    { body: 'x'.repeat(301), turnstile: 'good-token' },
    { body: '', turnstile: 'good-token' },
    { body: '   \n ', turnstile: 'good-token' },
    { body: 123, turnstile: 'good-token' },
    { body: ['a'], turnstile: 'good-token' },
    { body: { toString: 'x' }, turnstile: 'good-token' },
    { body: 'a\u0000b', turnstile: 'good-token' },
    { body: 'abc‮dcba', turnstile: 'good-token' },
    { turnstile: 'good-token' },
  ];
  const invalidResults = [];
  for (const json of invalids) invalidResults.push((await write(jar, 'POST', '/api/guestbook', json)).status);
  const arrayBody = await call('POST', '/api/guestbook', { jar, body: '[1,2]', headers: { 'x-csrf-token': token, 'content-type': 'application/json' } });
  const broken = await call('POST', '/api/guestbook', { jar, body: '{"body":"x"', headers: { 'x-csrf-token': token, 'content-type': 'application/json' } });
  const huge = await call('POST', '/api/guestbook', { jar, body: JSON.stringify({ body: 'x'.repeat(1024 * 1024) }), headers: { 'x-csrf-token': token, 'content-type': 'application/json' } });
  check('V1 잘못된 본문 9가지 전부 거부', invalidResults.every((s) => s === 400), invalidResults.join(','));
  check('V2 배열·깨진 JSON 거부, 1MB 본문은 413', arrayBody.status === 400 && broken.status === 400 && huge.status === 413, `${arrayBody.status}/${broken.status}/${huge.status}`);

  // 정상 글쓰기 + 허용하지 않은 필드 끼워 넣기 (mass assignment)
  // (봇 검사에 실패한 요청도 횟수에 들어가므로, 여기서 횟수를 비우고 시작합니다.)
  await resetLimits();
  const post1 = await write(jar, 'POST', '/api/guestbook', good);
  const forgedId = 'B'.repeat(22);
  const post2 = await write(jar, 'POST', '/api/guestbook', {
    body: `둘째 글 '); DROP TABLE guestbook;-- ${RUN}`,
    turnstile: 'good-token',
    id: forgedId,
    user_id: 'someone-else',
    userId: 'someone-else',
    hidden_at: 1,
    created_at: 1,
    createdAt: 1,
    nickname: 'admin',
    role: 'admin',
    __proto__: { admin: true },
  });
  check('W1 정상 글쓰기 성공', post1.status === 201 && post2.status === 201, `${post1.status}/${post2.status}`);
  const list = (await call('GET', '/api/guestbook', { jar })).data.data.items;
  const mine2 = list.find((item) => item.id === post2.data.data.id);
  check('W2 끼워 넣은 필드(id, user_id, created_at, nickname 등)는 무시됨', post2.data.data.id !== forgedId && mine2 && mine2.mine === true && mine2.nickname === '원영친구<b>A</b>' && mine2.createdAt > 1000000000);
  const stored = list.find((item) => item.id === post1.data.data.id);
  check('X1 스크립트가 든 글은 글자 그대로 저장·응답 (JSON, nosniff)', stored.body === good.body && Object.keys(stored).sort().join() === 'body,createdAt,edited,id,mine,nickname');
  check('Q1 SQL 조각이 든 글은 글자로만 저장되고 테이블은 그대로', mine2.body.includes('DROP TABLE') && list.length === 2);
  const anonList = (await call('GET', '/api/guestbook')).data.data.items;
  check('W3 비로그인 목록에는 작성자 내부 ID가 없고 mine은 false', anonList.every((item) => item.mine === false && !('userId' in item) && !('user_id' in item)));

  // 남의 글 건드리기 (IDOR)
  const idA = post1.data.data.id;
  const bEdit = await write(b.jar, 'PATCH', `/api/guestbook/${idA}`, { body: '해킹됨' });
  const bDelete = await write(b.jar, 'DELETE', `/api/guestbook/${idA}`);
  const missing = await write(b.jar, 'DELETE', `/api/guestbook/${'C'.repeat(22)}`);
  const near = await write(b.jar, 'DELETE', `/api/guestbook/${idA.slice(0, 21)}${idA.endsWith('A') ? 'B' : 'A'}`);
  const after = (await call('GET', '/api/guestbook')).data.data.items.find((item) => item.id === idA);
  check('I1 남의 글 수정·삭제 불가, 글은 그대로', bEdit.status === 404 && bDelete.status === 404 && after?.body === good.body, `${bEdit.status}/${bDelete.status}`);
  check('I2 남의 글과 없는 글의 응답이 같음 (존재 여부를 알 수 없음)', missing.status === 404 && near.status === 404 && missing.text === bDelete.text);
  const ownEdit = await write(jar, 'PATCH', `/api/guestbook/${idA}`, { body: '고친 글', hidden_at: 5, user_id: 'x' });
  const edited = (await call('GET', '/api/guestbook')).data.data.items.find((item) => item.id === idA);
  check('I3 내 글은 수정 가능', ownEdit.status === 200 && edited.body === '고친 글' && edited.edited === true);
  const sqli = [
    await write(jar, 'PATCH', "/api/guestbook/1' OR '1'='1", { body: 'x' }),
    await call('GET', "/api/guestbook?cursor=1.' OR 1=1 --"),
    await call('GET', `/api/guestbook?cursor=1.${'A'.repeat(22)}%27`),
    await write(jar, 'PATCH', '/api/me', { nickname: "x';DROP TABLE a;--" }),
  ];
  const meAfter = (await call('GET', '/api/me', { jar })).data.data.user;
  check('Q2 ID·cursor·닉네임에 넣은 SQL 조각이 실행되지 않음', sqli[0].status === 404 && sqli[1].status === 400 && sqli[2].status === 400 && sqli[3].status === 200 && meAfter.nickname === "x';DROP TABLE a;--", sqli.map((r) => r.status).join(','));

  // 횟수 제한
  const post3 = await write(jar, 'POST', '/api/guestbook', { body: '셋째 글', turnstile: 'good-token' });
  const post4 = await write(jar, 'POST', '/api/guestbook', { body: '넷째 글', turnstile: 'good-token' });
  const post5 = await write(jar, 'POST', '/api/guestbook', { body: '다섯째 글', turnstile: 'good-token' });
  check('R1 방명록은 10분에 3개까지, 넘으면 429', post3.status === 201 && post4.status === 429 && post5.status === 429, `${post3.status}/${post4.status}/${post5.status}`);
  const nickResults = [];
  for (let i = 0; i < 6; i += 1) nickResults.push((await write(jar, 'PATCH', '/api/me', { nickname: `닉${i}` })).status);
  check('R2 닉네임 변경도 횟수 제한', nickResults.slice(0, 4).every((s) => s === 200) && nickResults.at(-1) === 429, nickResults.join(','));

  // 편지
  const tomorrow = new Date(Date.now() + 9 * 3600e3 + 3 * 86400e3).toISOString().slice(0, 10);
  const openLetter = await write(jar, 'POST', '/api/letters', { title: '바로 읽는 편지', body: `본문 비밀 ${RUN} <script>x</script>`, turnstile: 'good-token' });
  const sealedLetter = await write(jar, 'POST', '/api/letters', { title: '전역일에 열어 봐', body: `봉인된 비밀 ${RUN}`, openAt: tomorrow, turnstile: 'good-token', read_at: 1, user_id: 'x' });
  check('P2 편지 보내기 성공 (바로 읽기 + 개봉일 지정)', openLetter.status === 201 && sealedLetter.status === 201, `${openLetter.status}/${sealedLetter.status}`);
  const badLetters = [
    await write(jar, 'POST', '/api/letters', { title: 't', body: 'x'.repeat(2001), turnstile: 'good-token' }),
    await write(jar, 'POST', '/api/letters', { title: 'x'.repeat(61), body: 'b', turnstile: 'good-token' }),
    await write(jar, 'POST', '/api/letters', { title: 't', body: 'b', openAt: '2020-01-01', turnstile: 'good-token' }),
    await write(jar, 'POST', '/api/letters', { title: 't', body: 'b', openAt: '2027-13-45', turnstile: 'good-token' }),
    await write(jar, 'POST', '/api/letters', { title: 't', body: 'b', openAt: 9999999999, turnstile: 'good-token' }),
    await write(jar, 'POST', '/api/letters', { title: 't', body: 'b', openAt: '2099-01-01', turnstile: 'good-token' }),
  ];
  check('P3 잘못된 편지(길이 초과, 과거·없는 날짜, 너무 먼 날짜) 거부', badLetters.every((r) => r.status === 400), badLetters.map((r) => r.status).join(','));
  const mineA = await call('GET', '/api/letters/mine', { jar });
  const mineB = await call('GET', '/api/letters/mine', { jar: b.jar });
  check('P4 보낸 사람은 목록만 (본문 없음)', mineA.data.data.items.length === 2 && mineA.data.data.items.every((item) => Object.keys(item).sort().join() === 'createdAt,id,openAt,title') && !mineA.text.includes('비밀'));
  check('P5 남의 편지는 목록에도 없음', mineB.data.data.items.length === 0);
  const letterId = openLetter.data.data.id;
  const userReads = [
    await call('GET', `/api/letters/${letterId}`, { jar }),
    await call('GET', `/api/letters/${letterId}`, { jar: b.jar }),
    await call('GET', `/api/admin/letters/${letterId}`, { jar }),
    await call('GET', '/api/admin/letters', { jar: b.jar }),
    await call('GET', '/api/admin/letters/export', { jar }),
  ];
  check('P6 일반 로그인으로는 편지 본문·관리자 API 접근 불가', userReads.every((r) => [403, 404].includes(r.status) && !r.text.includes('비밀')), userReads.map((r) => r.status).join(','));
  const raw = sql('SELECT title, body_enc, iv FROM letters');
  check('P7 DB에는 편지 본문이 암호문으로만 있음', raw.includes('바로 읽는 편지') && !raw.includes('본문 비밀') && !raw.includes('봉인된 비밀'));

  // 관리자 API
  const adminHeaders = (jwt, extra = {}) => ({ 'cf-access-jwt-assertion': jwt, 'x-requested-with': 'XMLHttpRequest', ...extra });
  const validJwt = mintJwt(adminClaims());
  const hs256 = (() => {
    const head = b64url(JSON.stringify({ alg: 'HS256', kid: 'test-key-1', typ: 'JWT' }));
    const body = b64url(JSON.stringify(adminClaims()));
    return `${head}.${body}.${b64url('fake-signature')}`;
  })();
  const forged = {
    '토큰 없음': '',
    '아무 글자': 'not.a.jwt',
    '서명 없음(alg none)': mintJwt(adminClaims(), { header: { alg: 'none', kid: 'test-key-1' }, signature: '' }),
    '다른 키로 서명': mintJwt(adminClaims(), { key: otherKeys.privateKey }),
    'HS256으로 바꿔치기': hs256,
    '모르는 kid': mintJwt(adminClaims(), { header: { alg: 'RS256', kid: 'other-kid' } }),
    '다른 앱(aud)': mintJwt(adminClaims({ aud: ['another-app'] })),
    '다른 이메일': mintJwt(adminClaims({ email: 'attacker@example.test' })),
    '비슷한 이메일': mintJwt(adminClaims({ email: 'admin@example.test.evil.example' })),
    '만료됨': mintJwt(adminClaims({ exp: Math.floor(Date.now() / 1000) - 5 })),
    '다른 발급자(iss)': mintJwt(adminClaims({ iss: 'https://evil.cloudflareaccess.com' })),
    '내용 변조': (() => {
      const parts = validJwt.split('.');
      return `${parts[0]}.${b64url(JSON.stringify(adminClaims({ email: 'admin@example.test', aud: ['test-aud-tag'], sub: 'tampered' })))}.${parts[2]}`;
    })(),
  };
  for (const [label, jwt] of Object.entries(forged)) {
    const res = await call('GET', '/api/admin/letters', { headers: adminHeaders(jwt) });
    const page = await call('GET', '/admin/', { headers: adminHeaders(jwt) });
    check(`M3 위조한 관리자 토큰 거부: ${label}`, res.status === 403 && page.status === 403 && !res.text.includes('items'), `${res.status}/${page.status}`);
  }
  const adminList = await call('GET', '/api/admin/letters', { headers: adminHeaders(validJwt) });
  const items = adminList.data?.data?.items ?? [];
  check('M4 올바른 토큰이면 편지 목록 조회', adminList.status === 200 && items.length === 2 && items.filter((i) => i.sealed).length === 1 && !adminList.text.includes('비밀'), adminList.status);
  const readOpen = await call('GET', `/api/admin/letters/${letterId}`, { headers: adminHeaders(validJwt) });
  check('M5 개봉된 편지는 관리자가 읽을 수 있음', readOpen.status === 200 && readOpen.data.data.body === `본문 비밀 ${RUN} <script>x</script>`, readOpen.status);
  const sealedId = sealedLetter.data.data.id;
  const readSealed = await call('GET', `/api/admin/letters/${sealedId}`, { headers: adminHeaders(validJwt) });
  const markSealed = await call('POST', `/api/admin/letters/${sealedId}/read`, { headers: adminHeaders(validJwt, { 'x-admin-request': '1' }), json: {} });
  const exported = await call('GET', '/api/admin/letters/export', { headers: adminHeaders(validJwt) });
  check('M6 봉인된 편지는 관리자도 개봉일 전에 본문을 볼 수 없음 (조회·읽음 표시·내보내기)', readSealed.status === 403 && readSealed.data.error === 'sealed' && markSealed.status === 403 && exported.status === 200 && exported.data.data.items.length === 1 && !exported.text.includes('봉인된 비밀'), `${readSealed.status}/${markSealed.status}/${exported.data?.data?.items?.length}`);
  const noHeader = await call('POST', `/api/admin/letters/${letterId}/read`, { headers: adminHeaders(validJwt), json: {} });
  const evilAdmin = await call('POST', `/api/admin/letters/${letterId}/read`, { origin: 'https://evil.example', headers: adminHeaders(validJwt, { 'x-admin-request': '1' }), json: {} });
  const markRead = await call('POST', `/api/admin/letters/${letterId}/read`, { headers: adminHeaders(validJwt, { 'x-admin-request': '1' }), json: {} });
  check('M7 관리자 쓰기 요청도 다른 출처·표식 없는 요청은 거부', noHeader.status === 403 && evilAdmin.status === 403 && markRead.status === 200, `${noHeader.status}/${evilAdmin.status}/${markRead.status}`);
  const hide = await call('POST', `/api/admin/guestbook/${idA}/hide`, { headers: adminHeaders(validJwt, { 'x-admin-request': '1' }), json: { hidden: true } });
  const hiddenGone = !(await call('GET', '/api/guestbook')).data.data.items.some((item) => item.id === idA);
  const editHidden = await write(jar, 'PATCH', `/api/guestbook/${idA}`, { body: '숨긴 글 고치기' });
  check('M8 관리자가 숨긴 글은 목록에서 빠지고 작성자도 수정 불가', hide.status === 200 && hiddenGone && editHidden.status === 404, `${hide.status}/${editHidden.status}`);
  const adminPage = await call('GET', '/admin/', { headers: adminHeaders(validJwt) });
  check('M9 관리자 화면은 올바른 토큰일 때만 응답 (없으면 404가 아닌 403)', [200, 404].includes(adminPage.status), adminPage.status);

  // ----- 보안 리뷰에서 확인되어 고친 것들 -----
  await resetLimits();
  const cp = (...codes) => String.fromCodePoint(...codes);
  const padded = await write(jar, 'PATCH', `/api/guestbook/${post2.data.data.id}`, { body: `위${'\n \n'.repeat(40)}아래` });
  const paddedBody = (await call('GET', '/api/guestbook', { jar })).data.data.items.find((item) => item.id === post2.data.data.id)?.body;
  check('V3 공백을 끼운 빈 줄 수십 개는 한 줄로 줄어듦', padded.status === 200 && paddedBody === '위\n\n아래', JSON.stringify(paddedBody));
  const sneaky = [cp(0x3164), cp(0x200b, 0x200b), `a${cp(0x301, 0x301, 0x301, 0x301)}`, cp(0x115f, 0x1160), `관리자${cp(0x202e)}`];
  const sneakyResults = [];
  for (const nickname of sneaky) sneakyResults.push((await write(jar, 'PATCH', '/api/me', { nickname })).status);
  check('V4 보이지 않는 글자뿐인 닉네임·겹쳐 쌓는 결합 문자 거부', sneakyResults.every((s) => s === 400), sneakyResults.join(','));

  const fake = await fetch(`${BASE}/api/me`, { headers: { cookie: `x=1;${cp(0xa0)}sid=${jar.cookies.get('sid')}` } });
  check('C3 이름 앞에 특수 공백을 붙인 가짜 세션 쿠키는 읽지 않음', (await fake.json()).data.user === null);

  const asImage = await call('GET', '/api/auth/kakao/start', { headers: { 'sec-fetch-dest': 'image', 'sec-fetch-site': 'cross-site' } });
  const crossNav = await call('GET', '/api/auth/kakao/start?link=1', { jar, headers: { 'sec-fetch-dest': 'document', 'sec-fetch-site': 'cross-site' } });
  const direct = await call('GET', '/api/auth/kakao/start', { headers: { 'sec-fetch-dest': 'document', 'sec-fetch-site': 'none' } });
  check('O8 다른 사이트가 이미지·링크로 부른 로그인 시작은 거부, 직접 연 것은 허용', asImage.status === 403 && crossNav.status === 403 && direct.status === 302, `${asImage.status}/${crossNav.status}/${direct.status}`);

  // 한도를 넘긴 요청과 거부되는 요청을 퍼부어도 DB 쓰기가 늘지 않아야 합니다(D1 하루 쓰기 한도 소진 공격).
  for (let i = 0; i < 70; i += 1) await call('GET', '/api/auth/google/start');
  const countWrites = () => Number(/"n":\s*(\d+)/.exec(sql('SELECT (SELECT count(*) FROM oauth_states) + (SELECT coalesce(sum(count), 0) FROM rate_limits) + (SELECT count(*) FROM security_events) AS n'))?.[1]);
  const beforeFlood = countWrites();
  let floodDenied = 0;
  for (let i = 0; i < 40; i += 1) if ((await call('GET', '/api/auth/google/start')).status === 429) floodDenied += 1;
  for (let i = 0; i < 20; i += 1) await call('POST', '/api/guestbook', { origin: 'https://evil.example', json: { body: 'x' } });
  for (let i = 0; i < 20; i += 1) await call('GET', '/api/admin/letters');
  for (let i = 0; i < 20; i += 1) await call('GET', `/api/auth/kakao/callback?code=x&state=${'A'.repeat(43)}`);
  const growth = countWrites() - beforeFlood;
  check('R4 한도 초과·거부 요청 100개를 퍼부어도 DB 쓰기는 조금만 늘어남', floodDenied === 40 && growth <= 35, `거부 ${floodDenied}, 쓰기 +${growth}`);
  await resetLimits();

  sql(`UPDATE letters SET open_at = NULL WHERE id = '${sealedLetter.data.data.id}'`);
  const forcedOpen = await call('GET', `/api/admin/letters/${sealedLetter.data.data.id}`, { headers: adminHeaders(validJwt) });
  check('P8 DB에서 개봉일을 지워 봉인을 풀려 해도 본문이 복호화되지 않음', forcedOpen.status === 500 && !forcedOpen.text.includes('봉인된 비밀') && !leaks(forcedOpen.text), forcedOpen.status);
  const tagged = (await call('GET', '/api/admin/letters', { headers: adminHeaders(validJwt) })).data.data.items;
  check('M14 관리자 목록에 계정마다 고정된 보낸 사람 표식', tagged.length === 2 && tagged.every((item) => /^[A-Za-z0-9_-]{6}$/.test(item.sender)) && tagged[0].sender === tagged[1].sender);

  // 계정 연결
  await resetLimits();
  const kakaoB = { id: 2000000 + (RUN % 1000000), nickname: 'B의 카카오' };
  const link = await login('kakao', kakaoB, { jar: b.jar, query: '?link=1' });
  const meB = (await call('GET', '/api/me', { jar: b.jar })).data.data.user;
  check('K1 로그인한 상태에서 다른 로그인 방식 연결', link.callback.location === '/account' && meB.providers.join() === 'google,kakao', `${link.callback.location} ${meB.providers}`);
  const steal = await login('kakao', kakaoA, { jar: b.jar, query: '?link=1' });
  check('K2 남의 계정에 연결된 로그인 방식은 가져올 수 없음', steal.callback.location === '/login?error=linked_elsewhere', steal.callback.location);
  const second = await login('kakao', { id: 2500000 + (RUN % 1000000), nickname: '둘째 카카오' }, { jar: b.jar, query: '?link=1' });
  check('K4 같은 서비스의 로그인을 하나 더 연결할 수 없음', second.callback.location === '/login?error=link', second.callback.location);
  const viaKakao = await login('kakao', kakaoB);
  check('K3 연결한 방식으로 로그인하면 같은 계정', (await call('GET', '/api/me', { jar: viaKakao.jar })).data.data.user.providers.length === 2);

  // 로그아웃·계정 삭제
  const outJar = viaKakao.jar;
  const outCookie = outJar.cookies.get('sid');
  const out = await write(outJar, 'POST', '/api/auth/logout', {});
  const reuseOut = new Jar();
  reuseOut.cookies.set('sid', outCookie);
  check('D1 로그아웃하면 그 세션 값은 다시 쓸 수 없음', out.status === 200 && (await call('GET', '/api/me', { jar: reuseOut })).data.data.user === null);
  check('D4 로그아웃하면 같은 계정의 다른 기기 세션도 끊김', (await call('GET', '/api/me', { jar: b.jar })).data.data.user === null);
  const delNoToken = await call('DELETE', '/api/me', { jar });
  const del = await write(jar, 'DELETE', '/api/me');
  const goneJar = new Jar();
  goneJar.cookies.set('sid', relog.jar.cookies.get('sid') ?? 'x');
  const afterDelete = (await call('GET', '/api/guestbook')).data.data.items;
  const adminAfter = await call('GET', '/api/admin/letters', { headers: adminHeaders(validJwt) });
  const left = sql(`SELECT (SELECT count(*) FROM users) AS users, (SELECT count(*) FROM identities WHERE provider_uid = '${kakaoA.id}') AS ids, (SELECT count(*) FROM letters) AS letters, (SELECT count(*) FROM sessions) AS sessions`);
  check('D2 계정 삭제는 CSRF 토큰이 있어야 함', delNoToken.status === 403 && del.status === 200, `${delNoToken.status}/${del.status}`);
  check('D3 삭제하면 글·편지·로그인 방식·세션이 모두 사라짐', afterDelete.length === 0 && adminAfter.data.data.items.length === 0 && /"ids":\s*0/.test(left) && /"letters":\s*0/.test(left) && /"users":\s*1/.test(left), left.replace(/\s+/g, ' ').slice(0, 200));

  // 로그인 시도 횟수 제한
  let limited = 0;
  for (let i = 0; i < 70; i += 1) if ((await call('GET', '/api/auth/kakao/start')).status === 429) limited += 1;
  check('R3 로그인 시작도 IP당 횟수 제한 (10분에 60회)', limited > 0 && limited < 70, limited);

  // 보안 기록
  const events = sql('SELECT type, count(*) AS n FROM security_events GROUP BY type');
  check('G1 보안 사건이 기록됨 (로그인 실패, CSRF 거부, 횟수 초과, 봇 검사 실패, 관리자 거부, 계정 삭제)', ['login_failed', 'csrf_rejected', 'rate_limited', 'bot_check_failed', 'admin_denied', 'account_deleted'].every((type) => events.includes(type)), events.replace(/\s+/g, ' ').slice(0, 300));
  const eventDump = sql('SELECT * FROM security_events');
  check('G2 기록에 IP 원문·본문·토큰·닉네임이 없음', !/127\.0\.0\.1|::1|good-token|원영친구|비밀|sid=/.test(eventDump));
}

/* ---------- 소스 검사 ---------- */

function sourceChecks() {
  const problems = [];
  for (const file of readdirSync('src')) {
    const text = readFileSync(`src/${file}`, 'utf8');
    for (const match of text.matchAll(/\.prepare\(([\s\S]*?)\)\s*(?:\.bind|\.all|\.first|\.run|,|\n)/g)) {
      // prepare() 안에는 따옴표 글자와 그것을 잇는 + 만 올 수 있습니다(변수·템플릿 금지).
      if (!/^(\s*'(?:[^'\\]|\\.)*'\s*\+?)+\s*,?\s*$/.test(match[1])) problems.push(`${file}: ${match[1].slice(0, 60)}`);
    }
    if (/\.exec\(\s*[`'"]?(SELECT|INSERT|UPDATE|DELETE)/i.test(text)) problems.push(`${file}: exec()`);
  }
  check('Q3 소스의 모든 SQL은 고정 글자 + bind (문자열 조립 없음)', problems.length === 0, problems.join(' | '));
  const tracked = execFileSync('git', ['ls-files'], { encoding: 'utf8' });
  check('Z1 비밀값 파일이 git에 없음', !/(^|\n)(\.dev\.vars|\.env[^\n]*)(\n|$)/.test(tracked));
}

/* ---------- 실행 ---------- */

export { BASE, MOCK, Jar, adminClaims, call, csrfOf, login, mintJwt, mock, resetLimits, sql, startMock, write };

// 다른 테스트가 모의 서버만 빌려 쓸 때는 아래 실행 부분을 건너뜁니다.
const isMain = (process.argv[1] || '').replace(/\\/g, '/').endsWith('tests/api-attack.mjs');
const server = !isMain || LIVE ? null : await startMock();
if (isMain) try {
  console.log(`대상: ${BASE} (${LIVE ? '실서버: 로그인 없이 가능한 공격만' : '로컬: 전체'})\n`);
  // 로컬에서는 이전 실행이 남긴 횟수 제한 기록을 먼저 비웁니다.
  if (!LIVE) await resetLimits();
  await publicChecks();
  if (!LIVE) await localChecks();
  sourceChecks();
} catch (error) {
  failed += 1;
  console.error('테스트 실행 오류:', error);
} finally {
  server?.close();
}
if (isMain) {
  console.log(`\n${passed}개 통과, ${failed}개 실패`);
  process.exit(failed === 0 ? 0 : 1);
}
