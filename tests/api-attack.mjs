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

// 로컬에서는 요청마다 가짜 접속 주소를 붙입니다(실서버에서는 Cloudflare가 이 헤더를 덮어쓰므로 붙이지 않습니다).
// resetLimits()를 부를 때마다 새 주소로 바뀌어, 앞 단계의 요청 수가 뒤 단계의 IP 제한에 걸리지 않습니다.
let testIpIndex = 1;
const testIp = () => `198.51.${Math.floor(testIpIndex / 250) % 250}.${(testIpIndex % 250) + 1}`;

async function call(method, path, { jar, json, body, headers = {}, origin = BASE, ip } = {}) {
  const sent = { ...headers };
  if (!LIVE && !('cf-connecting-ip' in sent)) sent['cf-connecting-ip'] = ip ?? testIp();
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
    // 카카오 웹훅 토큰을 검증할 때 쓰는 공개키 목록(같은 시험용 키).
    if (url.pathname === '/kakao/jwks') return send(200, { keys: [jwk] });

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
      // reuseCode: 로그인 서비스가 같은 코드를 두 번 받아 주는 (있어서는 안 되는) 경우를 흉내 냅니다.
      if (!mock.flags.reuseCode) mock.codes.delete(form.get('code'));
      const verifier = form.get('code_verifier') ?? '';
      const challengeOk = entry && entry.method === 'S256' && createHash('sha256').update(verifier).digest('base64url') === entry.challenge;
      const secretOk = form.get('client_secret') === `test-${provider}-secret`;
      mock.tokenCalls.push({ provider, challengeOk: Boolean(challengeOk), secretOk, redirectOk: entry && form.get('redirect_uri') === entry.redirectUri });
      // tokenRefuse: 로그인 서비스가 토큰 요청을 거절하는 경우(예: 클라이언트 시크릿이 틀림)를 흉내 냅니다.
      if (mock.flags.tokenRefuse) return send(401, mock.flags.tokenRefuse);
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
      // raw: JSON 글자를 그대로 보냅니다(자바스크립트 숫자로 정확히 적을 수 없는 큰 ID를 시험할 때).
      if (entry.user.raw) return send(200, entry.user.raw);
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

// 횟수 제한 기록을 비웁니다(DB의 기록 + Worker가 메모리에 기억해 둔 횟수표). 가짜 접속 주소도 새것으로 바꿉니다.
async function resetLimits() {
  sql('DELETE FROM rate_limits');
  testIpIndex += 1;
  await call('GET', '/api/config', { headers: { 'x-test-reset': '1' } });
}

// 시간 칸이 바뀌는 순간에 걸치면 횟수를 정확히 셀 수 없으므로, 경계가 가까우면 넘어갈 때까지 기다립니다.
async function awayFromBoundary(windowSeconds, margin) {
  const left = windowSeconds - ((Date.now() / 1000) % windowSeconds);
  if (left < margin) await new Promise((resolve) => setTimeout(resolve, (left + 1) * 1000));
}

const scalar = (command) => Number(/"n":\s*(-?\d+)/.exec(sql(command))?.[1]);
// 서로 다른 /64 대역의 IPv6 주소. same48이면 모두 한 /48 안에 있습니다.
const v6 = (index, same48 = true) => (same48 ? `2001:db8:aa:${index.toString(16)}::1` : `2001:db8:${index.toString(16)}:1::1`);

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
  // 실서버에서는 관리자 경로가 Worker에 닿기 전에 Cloudflare Access가 로그인 화면으로 돌려보냅니다(302).
  const toAccessLogin = (r) => LIVE && r.status === 302 && /^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com\/cdn-cgi\/access\/login\//.test(r.location || '');
  check('E1 오류 응답에 스택·쿼리 같은 내부 정보 없음', probes.every((r) => (r.status >= 400 || toAccessLogin(r)) && !leaks(r.text)), probes.map((r) => `${r.status}:${r.text.slice(0, 60)}`).join(' | '));
  check('E2 오류 응답은 짧은 코드만', probes.filter((r) => r.data).every((r) => Object.keys(r.data).sort().join() === 'error,ok'));

  // 본문 크기
  const big = await call('POST', '/api/guestbook', { body: JSON.stringify({ body: 'x'.repeat(1024 * 1024) }), headers: { 'content-type': 'application/json' } });
  check('B1 1MB 본문 거부', [401, 413].includes(big.status) && !leaks(big.text), big.status);

  // 카카오 웹훅 주소: 로그인 없이 누구나 부를 수 있는 유일한 쓰기 주소
  const hookType = { 'content-type': 'application/secevent+jwt' };
  const hookGarbage = await call('POST', '/api/webhooks/kakao', { origin: null, body: 'not-a-token', headers: hookType });
  const hookUnsigned = await call('POST', '/api/webhooks/kakao', { origin: null, headers: hookType, body: `${b64url(JSON.stringify({ alg: 'none', typ: 'secevent+jwt', kid: 'x' }))}.${b64url(JSON.stringify({ iss: 'https://kauth.kakao.com', sub: '1', iat: Math.floor(Date.now() / 1000), events: {} }))}.AA` });
  const hookFromPage = await call('POST', '/api/webhooks/kakao', { body: 'not-a-token', headers: hookType });
  const hookCross = await call('POST', '/api/webhooks/kakao', { origin: null, body: 'not-a-token', headers: { ...hookType, 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'no-cors' } });
  const hookGet = await call('GET', '/api/webhooks/kakao');
  check(
    'W1 웹훅 주소: 토큰이 아닌 글자·서명 없는 토큰은 400, 브라우저가 보낸 요청은 403, GET은 404, 내부 정보 없음',
    hookGarbage.status === 400 && hookGarbage.data?.err === 'invalid_request' && hookUnsigned.status === 400 && hookFromPage.status === 403 && hookCross.status === 403 && hookGet.status === 404 && ![hookGarbage, hookUnsigned, hookFromPage, hookCross].some((r) => leaks(r.text)),
    [hookGarbage, hookUnsigned, hookFromPage, hookCross, hookGet].map((r) => `${r.status}:${r.text.slice(0, 40)}`).join(' | '),
  );

  // 숨겨야 할 파일
  for (const path of ['/.dev.vars', '/.env', '/wrangler.jsonc', '/package.json', '/src/index.js', '/migrations/0001_init.sql', '/.git/config', '/DESIGN.local.md', '/tests/api-attack.mjs']) {
    const res = await call('GET', path);
    check(`P1 숨겨야 할 파일 없음 ${path}`, res.status === 404, res.status);
  }
}

/* ---------- 로그인해서 하는 공격 (로컬 전용) ---------- */

async function localChecks() {
  sql('DELETE FROM rate_limits; DELETE FROM letters; DELETE FROM guestbook; DELETE FROM sessions; DELETE FROM oauth_used; DELETE FROM identities; DELETE FROM users; DELETE FROM security_events;');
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
  check('L6 내 정보: 닉네임, 로그인 방식, 주인 계정인지(보통 계정은 false)만', meA.data?.data?.user?.nickname === '원영친구<b>A</b>' && Object.keys(meA.data.data.user).sort().join() === 'linked,nickname,owner,providers' && meA.data.data.user.owner === false && Object.keys(meA.data.data.user.linked[0]).sort().join() === 'linkedAt,provider,removable', JSON.stringify(meA.data));
  const startCookie = a.start.headers.getSetCookie().find((line) => line.startsWith('oauth=')) || '';
  const startState = new URL(a.start.location).searchParams.get('state');
  check('L9 로그인 진행 쿠키는 암호화돼 있어 state·PKCE 값이 보이지 않음', /^oauth=v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+;/.test(startCookie) && !startCookie.includes(startState) && /HttpOnly/i.test(startCookie), startCookie.slice(0, 40));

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
  // 같은 브라우저(진행 쿠키까지 그대로)가 같은 콜백 주소를 한 번 더 보내는 경우.
  // 로그인 서비스가 같은 코드를 두 번 받아 주더라도(reuseCode) 우리 쪽 기록 때문에 두 번째는 거부되어야 합니다.
  // (계정 A의 세션은 뒤에서 계속 쓰므로, 로그인을 여러 번 되풀이하는 검사는 다른 계정으로 합니다. 한 계정의 세션은 5개까지만 남습니다.)
  const kakaoO = { id: 1500000 + (RUN % 1000000), nickname: 'O 사용자' };
  mock.flags.reuseCode = true;
  const sameJar = new Jar();
  mock.nextUser.kakao = kakaoO;
  const firstStart = await call('GET', '/api/auth/kakao/start', { jar: sameJar });
  const keptCookie = sameJar.cookies.get('oauth');
  const firstBack = new URL((await fetch(firstStart.location, { redirect: 'manual' })).headers.get('location'));
  const firstDone = await call('GET', firstBack.pathname + firstBack.search, { jar: sameJar });
  const replayJar = new Jar();
  replayJar.cookies.set('oauth', keptCookie);
  const replay = await call('GET', firstBack.pathname + firstBack.search, { jar: replayJar });
  mock.flags.reuseCode = false;
  check('O3 state는 한 번만 사용 가능 (로그인 서비스가 코드를 다시 받아 줘도)', firstDone.location === '/' && replay.status === 302 && replay.location === '/login?error=state' && !replayJar.cookies.has('sid'), `${firstDone.location} / ${replay.location}`);
  const forgedCookie = new Jar();
  forgedCookie.cookies.set('oauth', `v1.${b64url(randomBytes(12))}.${b64url(randomBytes(200))}`);
  const forgedBack = await call('GET', `/api/auth/kakao/callback?code=x&state=${'B'.repeat(43)}`, { jar: forgedCookie });
  const plainCookie = new Jar();
  plainCookie.cookies.set('oauth', 'B'.repeat(43));
  const plainBack = await call('GET', `/api/auth/kakao/callback?code=x&state=${'B'.repeat(43)}`, { jar: plainCookie });
  check('O9 직접 만든 진행 쿠키(가짜 암호문, 예전 방식의 맨 state)로는 콜백 불가', forgedBack.location === '/login?error=state' && plainBack.location === '/login?error=state', `${forgedBack.location} / ${plainBack.location}`);
  await resetLimits();
  for (const next of ['https://evil.example', '//evil.example', '/\\evil.example', '/%2F%2Fevil.example', 'javascript:alert(1)', '/api/auth/logout', '/ok/../../x']) {
    const r = await login('kakao', kakaoO, { query: `?next=${encodeURIComponent(next)}` });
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
  // 로그인 서비스가 거절했을 때: 화면에는 provider만 보이고, 기록에는 막힌 단계와 서비스가 준 짧은 코드만 남습니다.
  // 코드 자리에 엉뚱한 글이 오면 기록에 넣지 않고 HTTP 상태만 남깁니다.
  await resetLimits();
  const failedWith = (detail) => scalar(`SELECT count(*) AS n FROM security_events WHERE type = 'login_failed' AND detail = '${detail}'`);
  const details = ['kakao:provider:token:KOE010', 'kakao:provider:token:http401', 'google:provider:idtoken:nonce'];
  const beforeRefusal = details.map(failedWith);
  mock.flags.tokenRefuse = { error: 'invalid_client', error_description: 'Bad client credentials', error_code: 'KOE010' };
  const refusedToken = await login('kakao', kakaoA, { jar: new Jar() });
  mock.flags.tokenRefuse = { error: 'x'.repeat(200), error_description: '<script>alert(1)</script>', error_code: "KOE010'; DROP TABLE users;--" };
  const refusedOdd = await login('kakao', kakaoA, { jar: new Jar() });
  mock.flags.tokenRefuse = null;
  mock.flags.googleBadNonce = true;
  const refusedNonce = await login('google', googleB, { jar: new Jar() });
  mock.flags.googleBadNonce = false;
  const afterRefusal = details.map(failedWith);
  const leaked = scalar("SELECT count(*) AS n FROM security_events WHERE detail LIKE '%DROP%' OR detail LIKE '%script%' OR detail LIKE '%Bad client%' OR detail LIKE '%xxxx%'");
  check(
    'O10 로그인 서비스가 거절하면 화면에는 provider만, 기록에는 단계와 짧은 코드만 남음(본문·엉뚱한 글은 남지 않음)',
    [refusedToken, refusedOdd, refusedNonce].every((r) => r.callback.location === '/login?error=provider' && !r.jar.cookies.has('sid')) &&
      afterRefusal.every((n, i) => n === beforeRefusal[i] + 1) &&
      leaked === 0,
    `${refusedToken.callback.location} ${refusedOdd.callback.location} ${refusedNonce.callback.location} / ${beforeRefusal} -> ${afterRefusal} / leaked=${leaked}`,
  );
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
    // 글자 방향을 뒤집는 문자만 있는 글(걸러 내면 빈 글). 다른 글자와 섞인 경우는 V10에서 봅니다.
    { body: '\u202e \u200b', turnstile: 'good-token' },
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
  check('X1 스크립트가 든 글은 글자 그대로 저장·응답 (JSON, nosniff)', stored.body === good.body && Object.keys(stored).sort().join() === 'body,createdAt,edited,id,mark,mine,nickname,owner');
  check('W4 방명록 글에 계정마다 고정된 표식, 주인 표시는 꺼져 있음', /^[0-9a-f]{6}$/.test(stored.mark) && stored.mark === mine2.mark && stored.owner === false, `${stored.mark} ${stored.owner}`);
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
    '전체 세션용 토큰(type org)': mintJwt(adminClaims({ type: 'org' })),
    'type 없음': mintJwt(adminClaims({ type: undefined })),
    'nbf를 글자로': mintJwt(adminClaims({ nbf: '0' })),
    '아직 유효하지 않음(nbf 미래)': mintJwt(adminClaims({ nbf: Math.floor(Date.now() / 1000) + 3600 })),
    '이메일 앞에 공백': mintJwt(adminClaims({ email: ' admin@example.test' })),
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
  const sneaky = [cp(0x3164), cp(0x200b, 0x200b), `a${cp(0x301, 0x301, 0x301, 0x301, 0x301, 0x301, 0x301, 0x301)}`, cp(0x115f, 0x1160), `관리자${cp(0x202e)}`];
  const sneakyResults = [];
  for (const nickname of sneaky) sneakyResults.push((await write(jar, 'PATCH', '/api/me', { nickname })).status);
  check('V4 보이지 않는 글자뿐인 닉네임·겹쳐 쌓는 결합 문자 거부', sneakyResults.every((s) => s === 400), sneakyResults.join(','));

  const fake = await fetch(`${BASE}/api/me`, { headers: { cookie: `x=1;${cp(0xa0)}sid=${jar.cookies.get('sid')}` } });
  check('C3 이름 앞에 특수 공백을 붙인 가짜 세션 쿠키는 읽지 않음', (await fake.json()).data.user === null);

  const asImage = await call('GET', '/api/auth/kakao/start', { headers: { 'sec-fetch-dest': 'image', 'sec-fetch-site': 'cross-site' } });
  const crossNav = await call('GET', '/api/auth/kakao/start?link=1', { jar, headers: { 'sec-fetch-dest': 'document', 'sec-fetch-site': 'cross-site' } });
  const direct = await call('GET', '/api/auth/kakao/start', { headers: { 'sec-fetch-dest': 'document', 'sec-fetch-site': 'none' } });
  check('O8 다른 사이트가 이미지·링크로 부른 로그인 시작은 거부, 직접 연 것은 허용', asImage.status === 403 && crossNav.status === 403 && direct.status === 302, `${asImage.status}/${crossNav.status}/${direct.status}`);

  // ----- 레드팀이 찾은 것: 로그인하지 않은 요청으로 DB 쓰기 한도를 소진시키기 -----
  // 로그인하지 않은 요청은 아무리 보내도 DB에 한 행도 쓰지 않아야 합니다.
  await awayFromBoundary(600, 30);
  await resetLimits();
  const inBatches = async (count, make) => {
    const out = [];
    for (let from = 0; from < count; from += 50) out.push(...(await Promise.all(Array.from({ length: Math.min(50, count - from) }, (_, i) => make(from + i)))));
    return out;
  };
  const dbRows = () => scalar('SELECT (SELECT count(*) FROM oauth_used) + (SELECT coalesce(sum(count), 0) FROM rate_limits) + (SELECT count(*) FROM sessions) + (SELECT count(*) FROM users) AS n');
  const eventRows = () => scalar('SELECT count(*) AS n FROM security_events');
  const rowsBefore = dbRows();
  const eventsBefore = eventRows();
  // (1) 한 /48 안에서 /64를 바꿔 가며 300번 로그인 시작: 통과는 하지만 DB에는 아무것도 남지 않음
  const rotated = await inBatches(300, (i) => call('GET', '/api/auth/google/start', { ip: v6(i + 1) }));
  // (2) 한 주소에서 100번: 60번 뒤로는 거부
  const oneAddress = [];
  for (let i = 0; i < 100; i += 1) oneAddress.push(await call('GET', '/api/auth/google/start', { ip: '203.0.113.77' }));
  // (3) 거부되는 요청 세 종류를 60번씩 (다른 Origin의 POST, 토큰 없는 관리자 API, 가짜 콜백)
  await inBatches(60, () => call('POST', '/api/guestbook', { origin: 'https://evil.example', json: { body: 'x' }, ip: '203.0.113.78' }));
  await inBatches(60, () => call('GET', '/api/admin/letters', { ip: '203.0.113.79' }));
  await inBatches(60, () => call('GET', `/api/auth/kakao/callback?code=x&state=${'A'.repeat(43)}`, { ip: '203.0.113.80' }));
  await new Promise((resolve) => setTimeout(resolve, 300));
  const rowGrowth = dbRows() - rowsBefore;
  const eventGrowth = eventRows() - eventsBefore;
  const passed302 = rotated.filter((r) => r.status === 302 && (r.location || '').startsWith(MOCK)).length;
  const refused = oneAddress.filter((r) => r.location === '/login?error=rate').length;
  check('R4 비로그인 요청 580개(/64를 바꿔 가며 300, 한 주소 100, 거부 요청 180)에 DB 쓰기 0행', passed302 === 300 && rowGrowth === 0, `통과 ${passed302}, 쓰기 +${rowGrowth}`);
  check('R5 한 주소의 로그인 시작은 10분에 60번까지', refused === 40, refused);
  check('R6 거부 기록은 종류별 1분 10건까지만 DB에 남음', eventGrowth <= 60, `기록 +${eventGrowth}`);
  // (4) 한 /48 대역 전체에도 상한이 있음: /64 700곳에서 보내면 600번 뒤로는 거부
  const wideFlood = await inBatches(700, (i) => call('GET', '/api/auth/kakao/start', { ip: `2001:db8:bb:${(i + 1).toString(16)}::1` }));
  const wideRefused = wideFlood.filter((r) => r.location === '/login?error=rate').length;
  check('R7 IPv6 /48 대역 전체에도 로그인 시작 상한 (/64를 바꿔도 600번까지)', wideRefused === 100 && dbRows() - rowsBefore === 0, wideRefused);
  // (5) 읽기 요청도 IP당 1분 150번까지
  await awayFromBoundary(60, 8);
  const reads = await inBatches(200, () => call('GET', '/api/guestbook', { ip: '203.0.113.81' }));
  check('R8 읽기 요청도 IP당 횟수 제한 (1분 150번, 넘으면 DB를 읽기 전에 거부)', reads.filter((r) => r.status === 200).length === 150 && reads.filter((r) => r.status === 429).length === 50, reads.filter((r) => r.status === 429).length);
  await resetLimits();

  // 같은 순간에 몰린 요청: 한도만큼만 통과하고, DB의 횟수도 한도를 넘지 않음
  const burstUser = await login('kakao', { id: 4100000 + (RUN % 1000000), nickname: '몰아치기' });
  const burstToken = await csrfOf(burstUser.jar);
  const burst = await Promise.all(Array.from({ length: 60 }, (_, i) => call('POST', '/api/guestbook', { jar: burstUser.jar, json: { body: `몰아치기 ${i}`, turnstile: 'good-token' }, headers: { 'x-csrf-token': burstToken } })));
  const burstCount = scalar("SELECT coalesce(max(count), 0) AS n FROM rate_limits WHERE key LIKE 'gb:%'");
  check('R9 같은 순간의 글 60개 중 3개만 통과, DB 횟수도 3', burst.filter((r) => r.status === 201).length === 3 && burst.filter((r) => r.status === 429).length === 57 && burstCount === 3, `${burst.filter((r) => r.status === 201).length}개 통과, 횟수 ${burstCount}`);
  // 봇 검사에 실패한 시도는 글 수 한도에 들어가지 않음
  await resetLimits();
  const failedTries = [];
  for (let i = 0; i < 5; i += 1) failedTries.push((await write(burstUser.jar, 'POST', '/api/guestbook', { body: '봇 검사 실패', turnstile: 'forged' })).status);
  const dayCount = scalar("SELECT coalesce(sum(count), 0) AS n FROM rate_limits WHERE key LIKE 'gb%'");
  check('R10 봇 검사에 실패한 시도는 하루 한도를 쓰지 않음', failedTries.every((s) => s === 403) && dayCount === 0, `${failedTries.join(',')} 횟수 ${dayCount}`);

  // 가입 → 삭제 → 다시 가입 되풀이: 같은 로그인은 하루 3번까지만 새로 가입
  await resetLimits();
  const loopUser = { id: 4200000 + (RUN % 1000000), nickname: '되풀이' };
  const loopResults = [];
  for (let i = 0; i < 5; i += 1) {
    const round = await login('kakao', loopUser);
    loopResults.push(round.callback.location);
    if (round.jar.cookies.has('sid')) await write(round.jar, 'DELETE', '/api/me');
  }
  check('R11 가입·삭제 되풀이는 하루 3번까지 (4번째 가입부터 거부)', loopResults.slice(0, 3).every((l) => l === '/') && loopResults[3] === '/login?error=rate' && loopResults[4] === '/login?error=rate', loopResults.join(' '));
  // 한 계정의 세션은 5개까지만 남음
  await awayFromBoundary(3600, 20);
  await resetLimits();
  const manyUser = { id: 4300000 + (RUN % 1000000), nickname: '여러기기' };
  for (let i = 0; i < 7; i += 1) await login('kakao', manyUser);
  const sessionCount = scalar(`SELECT count(*) AS n FROM sessions WHERE user_id = (SELECT user_id FROM identities WHERE provider_uid = '${manyUser.id}')`);
  check('S3 한 계정의 세션은 최근 5개까지만 남음', sessionCount === 5, sessionCount);
  // 한 계정으로 로그인을 끝없이 되풀이할 수 없음 (1시간 10번)
  const hammer = [];
  for (let i = 0; i < 5; i += 1) hammer.push((await login('kakao', manyUser)).callback.location);
  check('R12 한 계정의 로그인은 1시간 10번까지', hammer.slice(0, 3).every((l) => l === '/') && hammer[3] === '/login?error=rate' && hammer[4] === '/login?error=rate', hammer.join(' '));
  await resetLimits();

  // 카카오가 준 값 검증
  const big = await login('kakao', { raw: '{"id":9007199254740993,"kakao_account":{"profile":{"nickname":"big"}}}' });
  const bigEdge = await login('kakao', { raw: '{"id":9007199254740992,"kakao_account":{"profile":{"nickname":"big"}}}' });
  const zeroPad = await login('kakao', { raw: '{"id":"0007","kakao_account":{"profile":{"nickname":"zero"}}}' });
  check('K5 정확히 표현할 수 없는 큰 카카오 ID·0으로 시작하는 ID는 거부', big.callback.location === '/login?error=provider' && bigEdge.callback.location === '/login?error=provider' && zeroPad.callback.location === '/login?error=provider', `${big.callback.location} ${bigEdge.callback.location} ${zeroPad.callback.location}`);
  const blankNick = await login('kakao', { id: 4400000 + (RUN % 1000000), nickname: cp(0x2800, 0x2800, 0x2800) });
  const reservedNick = await login('kakao', { id: 4500000 + (RUN % 1000000), nickname: '관 리 자' });
  const hashNick = await login('kakao', { id: 4600000 + (RUN % 1000000), nickname: `친구 #a1b2c3${cp(0x202e)}` });
  const nickOf = async (result) => (await call('GET', '/api/me', { jar: result.jar })).data.data.user.nickname;
  check('K6 카카오 닉네임도 같은 규칙으로 검사 (빈칸뿐·관리자 흉내는 기본 이름, #는 뺌)', blankNick.callback.location === '/account?new=1' && (await nickOf(blankNick)) === '방문자' && (await nickOf(reservedNick)) === '방문자' && (await nickOf(hashNick)) === '친구 a1b2c3', `${await nickOf(blankNick)} / ${await nickOf(reservedNick)} / ${await nickOf(hashNick)}`);

  // 닉네임·본문 규칙
  const badNicks = ['a#b', `a${cp(0xff03)}b`, '관리자', 'ADMIN', '신 원영', 'won.nyoi', cp(0x2800), cp(0xfffc), cp(0xffff), cp(0x378), `x${cp(0xe0020).repeat(5)}`];
  const badNickResults = [];
  for (const nickname of badNicks) badNickResults.push((await write(hashNick.jar, 'PATCH', '/api/me', { nickname })).status);
  // 2차 재공격에서 통과했던 것: 보이지 않는 글자를 끼운 주인 이름, 닮은 글자, 앞뒤에 글자를 붙인 이름, '#' 닮은 기호, 짝 없는 대리 문자
  const sneakyNicks = [
    `원${cp(0x200d)}영`,
    `원영${cp(0xfe0f)}`,
    `원${cp(0x34f)}영`,
    `${cp(0x430)}dmin`,
    cp(0xff41, 0xff44, 0xff4d, 0xff49, 0xff4e),
    '신원영님',
    '사이트 관리자',
    '주인',
    `me ${cp(0x266f)}a1b2c3`,
    '원영 (주인)',
    '이 사이트 주인',
    'Wonyoung (owner)',
    `원영이 ${cp(0x203b)}3fa9c1`,
    `r${String.fromCharCode(0xd800)}x`,
    `x${cp(0xe0080)}`,
  ];
  const sneakyNickResults = [];
  for (const nickname of sneakyNicks) sneakyNickResults.push((await write(hashNick.jar, 'PATCH', '/api/me', { nickname })).status);
  const okNick = await write(hashNick.jar, 'PATCH', '/api/me', { nickname: '원영이 친구' });
  const okNick2 = await write(hashNick.jar, 'PATCH', '/api/me', { nickname: 'badminton 좋아' });
  check('V5 닉네임에 #, 주인·관리자 이름, 빈칸으로 보이는 글자 불가', badNickResults.every((s) => s === 400) && okNick.status === 200, `${badNickResults.join(',')} / ${okNick.status}`);
  check('V8 보이지 않는 글자·닮은 글자·덧붙인 글자로 주인·관리자 이름 흉내 불가 (평범한 이름은 통과)', sneakyNickResults.every((s) => s === 400) && okNick2.status === 200, `${sneakyNickResults.join(',')} / ${okNick2.status}`);
  const loneBody = await write(jar, 'PATCH', `/api/guestbook/${post2.data.data.id}`, { body: `글${String.fromCharCode(0xd800).repeat(5)}` });
  check('V9 짝 없는 대리 문자가 든 글 거부 (저장하면 깨진 글자로 3배 늘어남)', loneBody.status === 400, loneBody.status);
  const stacked = [`a${(cp(0x301, 0x301) + cp(0xe0020)).repeat(20)}`, `a${(cp(0x301, 0x301) + cp(0x200d)).repeat(20)}`, `${cp(0xf40)}${(cp(0xf90, 0xf90) + cp(0x200d)).repeat(10)}`];
  const stackedResults = [];
  for (const body of stacked) stackedResults.push((await write(jar, 'PATCH', `/api/guestbook/${post2.data.data.id}`, { body })).status);
  check('V6 보이지 않는 글자를 끼워 결합 문자를 쌓는 우회 거부', stackedResults.every((s) => s === 400), stackedResults.join(','));
  const lines16 = await write(jar, 'PATCH', `/api/guestbook/${post2.data.data.id}`, { body: Array.from({ length: 16 }, () => 'a').join('\n') });
  const lines15 = await write(jar, 'PATCH', `/api/guestbook/${post2.data.data.id}`, { body: Array.from({ length: 15 }, () => 'a').join('\n') });
  const tallLetter = await write(jar, 'POST', '/api/letters', { title: '줄바꿈', body: Array.from({ length: 101 }, () => 'a').join('\n'), turnstile: 'good-token' });
  check('V7 한 글자씩 줄을 바꿔 화면을 차지하는 글 거부 (방명록 15줄, 편지 100줄)', lines16.status === 400 && lines16.data.error === 'too_many_lines' && lines15.status === 200 && tallLetter.status === 400, `${lines16.status}/${lines15.status}/${tallLetter.status}`);
  await resetLimits();

  sql(`UPDATE letters SET open_at = NULL WHERE id = '${sealedLetter.data.data.id}'`);
  const forcedOpen = await call('GET', `/api/admin/letters/${sealedLetter.data.data.id}`, { headers: adminHeaders(validJwt) });
  const forcedRead = await call('POST', `/api/admin/letters/${sealedLetter.data.data.id}/read`, { headers: adminHeaders(validJwt, { 'x-admin-request': '1' }), json: {} });
  const readAtAfter = sql(`SELECT read_at FROM letters WHERE id = '${sealedLetter.data.data.id}'`);
  check('P8 DB에서 개봉일을 지워 봉인을 풀려 해도 본문이 복호화되지 않음', forcedOpen.status === 422 && forcedOpen.data.error === 'unreadable' && !forcedOpen.text.includes('봉인된 비밀') && !leaks(forcedOpen.text), forcedOpen.status);
  check('P9 풀 수 없는 편지는 읽음으로 표시되지 않음', forcedRead.status === 422 && /"read_at":\s*null/.test(readAtAfter), `${forcedRead.status}`);
  const exportBroken = await call('GET', '/api/admin/letters/export', { headers: adminHeaders(validJwt) });
  const exportedItems = exportBroken.data?.data?.items ?? [];
  check('P10 풀 수 없는 편지가 섞여 있어도 내보내기는 계속됨 (그 편지만 본문 없음)', exportBroken.status === 200 && exportedItems.length === 2 && exportedItems.filter((item) => item.body === null).length === 1 && exportedItems.some((item) => typeof item.body === 'string' && item.body.includes('본문 비밀')), `${exportBroken.status} ${exportedItems.map((item) => typeof item.body).join(',')}`);
  const tagged = (await call('GET', '/api/admin/letters', { headers: adminHeaders(validJwt) })).data.data.items;
  check('M14 관리자 목록에 계정마다 고정된 보낸 사람 표식', tagged.length === 2 && tagged.every((item) => /^[A-Za-z0-9_-]{6}$/.test(item.sender)) && tagged[0].sender === tagged[1].sender);

  // 계정 연결
  await resetLimits();
  const kakaoB = { id: 2000000 + (RUN % 1000000), nickname: 'B의 카카오' };
  const link = await login('kakao', kakaoB, { jar: b.jar, query: '?link=1' });
  const meB = (await call('GET', '/api/me', { jar: b.jar })).data.data.user;
  check('K1 로그인한 상태에서 다른 로그인 방식 연결', link.callback.location === '/account' && meB.providers.join() === 'google,kakao', `${link.callback.location} ${meB.providers}`);
  const steal = await login('kakao', kakaoA, { jar: b.jar, query: '?link=1' });
  check('K2 남의 계정에 연결된 로그인 방식은 가져올 수 없음 (이유는 계정 화면에 표시)', steal.callback.location === '/account?notice=linked_elsewhere', steal.callback.location);
  const second = await login('kakao', { id: 2500000 + (RUN % 1000000), nickname: '둘째 카카오' }, { jar: b.jar, query: '?link=1' });
  check('K4 같은 서비스의 로그인을 하나 더 연결할 수 없음', second.callback.location === '/account?notice=link', second.callback.location);
  const usersBeforeLoose = scalar('SELECT count(*) AS n FROM users');
  const looseLink = await call('GET', '/api/auth/kakao/start?link=1', { jar: new Jar() });
  check('K11 로그인하지 않은 채 연결 주소를 열면 새 계정을 만들지 않고 로그인 화면으로', looseLink.status === 302 && looseLink.location === '/login?next=/account' && scalar('SELECT count(*) AS n FROM users') === usersBeforeLoose, looseLink.location);
  const viaKakao = await login('kakao', kakaoB);
  check('K3 연결한 방식으로 로그인하면 같은 계정', (await call('GET', '/api/me', { jar: viaKakao.jar })).data.data.user.providers.length === 2);

  // ----- 레드팀이 찾은 것: 잠깐 빌린 세션으로 자기 로그인을 남의 계정에 연결해 두기 -----
  await resetLimits();
  const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const cUser = { id: `${RUN}8888` };
  const cKakao = { id: 2700000 + (RUN % 1000000), nickname: 'C의 카카오' };
  const c = await login('google', cUser);
  sql('UPDATE sessions SET created_at = created_at - 3600');
  const staleLink = await call('GET', '/api/auth/kakao/start?link=1', { jar: c.jar });
  sql('UPDATE sessions SET created_at = created_at + 3600');
  check('K7 로그인한 지 오래된 세션으로는 다른 로그인 방식을 연결할 수 없음', staleLink.status === 302 && staleLink.location === '/account?notice=relogin', staleLink.location);
  const linkedEvents = () => scalar("SELECT count(*) AS n FROM security_events WHERE type = 'identity_linked'");
  const linkedBefore = linkedEvents();
  const cLink = await login('kakao', cKakao, { jar: c.jar, query: '?link=1' });
  await pause(300);
  const cMe = (await call('GET', '/api/me', { jar: c.jar })).data.data.user;
  check('K8 연결하면 기록이 남고, 계정 화면에 처음 방식과 나중에 연결한 방식이 구분됨', cLink.callback.location === '/account' && linkedEvents() === linkedBefore + 1 && cMe.linked.map((item) => `${item.provider}:${item.removable}`).join() === 'google:false,kakao:true', JSON.stringify(cMe.linked));
  // 연결해 둔 로그인(카카오)으로 들어온 사람은 원래 로그인(구글)을 뗄 수 없고, 원래 주인은 그 연결을 뗄 수 있음
  const intruder = await login('kakao', cKakao);
  const dropFirst = await write(intruder.jar, 'DELETE', '/api/me/identities/google');
  const dropNoToken = await call('DELETE', '/api/me/identities/kakao', { jar: c.jar });
  // 해제도 방금 로그인한 세션에서만 됩니다(오래전에 훔친 세션으로 남의 로그인을 떼지 못하게).
  sql('UPDATE sessions SET created_at = created_at - 3600');
  const dropStale = await write(c.jar, 'DELETE', '/api/me/identities/kakao');
  sql('UPDATE sessions SET created_at = created_at + 3600');
  check('K12 로그인한 지 오래된 세션으로는 로그인 방식을 해제할 수 없음', dropStale.status === 403 && dropStale.data.error === 'relogin', `${dropStale.status} ${dropStale.data?.error}`);
  const dropLinked = await write(c.jar, 'DELETE', '/api/me/identities/kakao');
  // 떼고 바로 다른 것을 붙이는 바꿔치기: 해제 뒤 하루 동안은 새로 연결할 수 없습니다.
  const swapTry = await call('GET', '/api/auth/kakao/start?link=1', { jar: c.jar });
  check('K13 해제한 뒤 하루 동안은 새 로그인 방식을 연결할 수 없음', swapTry.status === 302 && swapTry.location === '/account?notice=link_wait', swapTry.location);
  const dropAgain = await write(c.jar, 'DELETE', '/api/me/identities/kakao');
  const intruderAfter = (await call('GET', '/api/me', { jar: intruder.jar })).data.data.user;
  const cAfter = (await call('GET', '/api/me', { jar: c.jar })).data.data.user;
  check('K9 처음 가입한 방식은 해제 불가, 연결한 방식은 CSRF 토큰이 있어야 해제', dropFirst.status === 409 && dropFirst.data.error === 'first_identity' && dropNoToken.status === 403 && dropLinked.status === 200 && dropAgain.status === 404 && cAfter?.providers.join() === 'google', `${dropFirst.status}/${dropNoToken.status}/${dropLinked.status}/${dropAgain.status}`);
  const kakaoAgain = await login('kakao', cKakao);
  const kakaoAgainMe = (await call('GET', '/api/me', { jar: kakaoAgain.jar })).data.data.user;
  check('K10 해제하면 그 방식으로 들어와 있던 세션이 끊기고, 그 로그인은 더 이상 이 계정으로 들어오지 못함', intruderAfter === null && kakaoAgainMe.providers.join() === 'kakao', JSON.stringify(kakaoAgainMe));

  // 보낸 사람 이름: 편지에는 보낼 때의 닉네임이 남음
  await write(c.jar, 'PATCH', '/api/me', { nickname: 'C처음' });
  const cLetter = await write(c.jar, 'POST', '/api/letters', { title: `이름 고정 ${RUN}`, body: '본문', turnstile: 'good-token' });
  await write(c.jar, 'PATCH', '/api/me', { nickname: 'C나중' });
  const cRow = (await call('GET', '/api/admin/letters', { headers: adminHeaders(validJwt) })).data.data.items.find((item) => item.id === cLetter.data?.data?.id);
  check('M15 편지를 보낸 뒤 닉네임을 바꿔도 받은 편지에는 보낼 때의 이름이 남음', cRow?.senderName === 'C처음' && cRow.nickname === 'C나중' && /^[0-9a-f]{6}$/.test(cRow.sender), JSON.stringify(cRow));

  // 주인 표시: 관리자만 지정할 수 있고, 주인과 헷갈리는 이름은 주인만 쓸 수 있음
  const ownerHeaders = adminHeaders(validJwt, { 'x-admin-request': '1' });
  const ownerNoLogin = await call('POST', '/api/admin/owner', { headers: ownerHeaders, json: {} });
  const ownerByUser = await write(c.jar, 'POST', '/api/admin/owner', {});
  const reservedBefore = await write(c.jar, 'PATCH', '/api/me', { nickname: '원영' });
  const ownerSet = await call('POST', '/api/admin/owner', { jar: c.jar, headers: ownerHeaders, json: {} });
  const reservedAfter = await write(c.jar, 'PATCH', '/api/me', { nickname: '원영' });
  const cPost = await write(c.jar, 'POST', '/api/guestbook', { body: '주인 글', turnstile: 'good-token' });
  const ownerItems = (await call('GET', '/api/guestbook')).data.data.items;
  check(
    'M16 주인 표시는 관리자만 지정, 배지는 주인 글에만, 주인 이름은 주인만',
    ownerNoLogin.status === 409 && ownerByUser.status === 403 && reservedBefore.status === 400 && ownerSet.status === 200 && reservedAfter.status === 200 && ownerItems.find((item) => item.id === cPost.data?.data?.id)?.owner === true && ownerItems.filter((item) => item.owner).length === 1,
    `${ownerNoLogin.status}/${ownerByUser.status}/${reservedBefore.status}/${ownerSet.status}/${reservedAfter.status}`,
  );

  // ----- 주인 계정의 받은 편지함(/api/inbox): 주인으로 표시된 계정이, 방금 로그인한 세션으로만 읽음 -----
  // 이 시점에 c가 주인이고, hashNick은 로그인한 보통 계정입니다.
  await resetLimits();
  const inboxSecret = `편지함 비밀 ${RUN}`;
  const inboxOpen = await write(hashNick.jar, 'POST', '/api/letters', { title: `편지함 ${RUN}`, body: `${inboxSecret} <img src=x onerror=alert(1)>`, turnstile: 'good-token' });
  const inboxSealed = await write(hashNick.jar, 'POST', '/api/letters', { title: `편지함 봉인 ${RUN}`, body: `${inboxSecret} 봉인`, openAt: tomorrow, turnstile: 'good-token' });
  const inboxId = inboxOpen.data?.data?.id;
  const inboxSealedId = inboxSealed.data?.data?.id;
  const inboxDenied = () => scalar("SELECT count(*) AS n FROM security_events WHERE type = 'forbidden' AND detail = 'inbox'");
  const deniedBefore = inboxDenied();
  const strangers = [
    await call('GET', '/api/inbox'),
    await call('GET', `/api/inbox/${inboxId}`),
    await call('POST', `/api/inbox/${inboxId}/read`, { json: {} }),
    await call('GET', '/api/inbox', { jar: hashNick.jar }),
    await call('GET', `/api/inbox/${inboxId}`, { jar: hashNick.jar }),
    await write(hashNick.jar, 'POST', `/api/inbox/${inboxId}/read`, {}),
    // 주인인 척하는 값을 요청에 실어 보내도 소용없음
    await call('GET', '/api/inbox?owner=1&is_owner=1', { jar: hashNick.jar, headers: { 'x-owner': '1', 'x-admin-request': '1', 'cf-access-jwt-assertion': 'not.a.jwt' } }),
  ];
  const meFlags = [(await call('GET', '/api/me', { jar: c.jar })).data.data.user.owner, (await call('GET', '/api/me', { jar: hashNick.jar })).data.data.user.owner];
  check(
    'IB1 받은 편지함은 로그인하지 않았거나 주인이 아닌 계정에게 열리지 않고(401·403), 본문이 새지 않으며, 시도가 기록됨',
    strangers.slice(0, 3).every((r) => r.status === 401) && strangers.slice(3).every((r) => r.status === 403 && r.data?.error === 'forbidden') && strangers.every((r) => !r.text.includes('편지함')) &&
      inboxDenied() > deniedBefore && meFlags[0] === true && meFlags[1] === false,
    `${strangers.map((r) => r.status).join(',')} / 기록 ${deniedBefore}->${inboxDenied()} / owner=${meFlags.join()}`,
  );

  const inboxList = await call('GET', '/api/inbox', { jar: c.jar });
  const inboxItems = inboxList.data?.data?.items ?? [];
  const listedOpen = inboxItems.find((item) => item.id === inboxId);
  const listedSealed = inboxItems.find((item) => item.id === inboxSealedId);
  const inboxRead = await call('GET', `/api/inbox/${inboxId}`, { jar: c.jar });
  const inboxReadSealed = await call('GET', `/api/inbox/${inboxSealedId}`, { jar: c.jar });
  const markNoToken = await call('POST', `/api/inbox/${inboxId}/read`, { jar: c.jar, json: {} });
  const markCross = await call('POST', `/api/inbox/${inboxId}/read`, { jar: c.jar, json: {}, origin: 'https://evil.example', headers: { 'x-csrf-token': await csrfOf(c.jar) } });
  const markSealedInbox = await write(c.jar, 'POST', `/api/inbox/${inboxSealedId}/read`, {});
  const unreadStill = (await call('GET', '/api/inbox', { jar: c.jar })).data.data.items.find((item) => item.id === inboxId)?.readAt;
  const markOk = await write(c.jar, 'POST', `/api/inbox/${inboxId}/read`, {});
  const readNow = (await call('GET', '/api/inbox', { jar: c.jar })).data.data.items.find((item) => item.id === inboxId)?.readAt;
  check(
    'IB2 주인 계정은 편지 목록과 본문을 읽고, 봉인된 편지는 제목만 보이며, 읽음 표시는 이 사이트의 화면에서 보낸 요청만 받음',
    inboxList.status === 200 && inboxList.data.data.freshFor > 3000 && inboxList.data.data.freshFor <= 3600 && listedOpen?.sealed === false && listedSealed?.sealed === true && !inboxList.text.includes(inboxSecret) &&
      inboxRead.status === 200 && inboxRead.data.data.body.startsWith(inboxSecret) && inboxRead.headers.get('cache-control') === 'no-store' &&
      inboxReadSealed.status === 403 && inboxReadSealed.data.error === 'sealed' && !inboxReadSealed.text.includes(inboxSecret) && markSealedInbox.status === 403 &&
      markNoToken.status === 403 && markCross.status === 403 && unreadStill === null && markOk.status === 200 && typeof readNow === 'number',
    `${inboxList.status}/${inboxRead.status}/${inboxReadSealed.status} mark ${markNoToken.status}/${markCross.status}/${markSealedInbox.status}/${markOk.status} readAt ${unreadStill}->${readNow} cache=${inboxRead.headers.get('cache-control')}`,
  );

  // 편지함으로는 읽기만 됩니다: 내보내기·지우기·숨기기·주인 지정 같은 관리자 기능은 이 길에 없습니다.
  const inboxShapes = [
    await call('GET', '/api/inbox/export', { jar: c.jar }),
    await call('GET', `/api/inbox/${inboxId}/read`, { jar: c.jar }),
    await call('GET', `/api/inbox/${inboxId}/export`, { jar: c.jar }),
    await write(c.jar, 'DELETE', `/api/inbox/${inboxId}`),
    await write(c.jar, 'PATCH', `/api/inbox/${inboxId}`, { body: 'x' }),
    await write(c.jar, 'POST', '/api/inbox', {}),
    await write(c.jar, 'POST', `/api/inbox/${inboxId}/hide`, { hidden: true }),
    await call('GET', "/api/inbox/x' OR '1'='1", { jar: c.jar }),
    await call('GET', `/api/inbox/${inboxId}/read/extra`, { jar: c.jar }),
    await call('GET', '/api/admin/letters', { jar: c.jar }),
    await call('GET', '/api/admin/letters/export', { jar: c.jar }),
    await write(c.jar, 'POST', '/api/admin/owner', {}, { 'x-admin-request': '1' }),
  ];
  check(
    'IB3 편지함 주소로는 읽기만 됨: 없는 동작·관리자 API는 주인 계정에게도 열리지 않음',
    inboxShapes.slice(0, 9).every((r) => r.status === 404) && inboxShapes.slice(9).every((r) => r.status === 403) && inboxShapes.every((r) => !r.text.includes(inboxSecret) && !leaks(r.text)),
    inboxShapes.map((r) => r.status).join(','),
  );

  // 로그인한 지 1시간이 넘은 세션으로는 주인 계정이어도 열리지 않음(세션의 로그인 시각을 1시간 2분 전으로 돌려 확인)
  sql('UPDATE sessions SET created_at = created_at - 3720 WHERE user_id IN (SELECT id FROM users WHERE is_owner = 1)');
  const staleReads = [
    await call('GET', '/api/inbox', { jar: c.jar }),
    await call('GET', `/api/inbox/${inboxId}`, { jar: c.jar }),
    await write(c.jar, 'POST', `/api/inbox/${inboxId}/read`, {}),
  ];
  const staleMe = await call('GET', '/api/me', { jar: c.jar });
  sql('UPDATE sessions SET created_at = created_at + 3720 WHERE user_id IN (SELECT id FROM users WHERE is_owner = 1)');
  const freshAgain = await call('GET', `/api/inbox/${inboxId}`, { jar: c.jar });
  check(
    'IB4 로그인한 지 1시간이 지난 세션으로는 주인 계정이어도 편지가 열리지 않음 (사이트의 다른 기능은 그대로)',
    staleReads.every((r) => r.status === 403 && r.data?.error === 'inbox_relogin' && !r.text.includes('편지함')) && staleMe.status === 200 && staleMe.data.data.user !== null && freshAgain.status === 200,
    `${staleReads.map((r) => `${r.status} ${r.data?.error}`).join(', ')} / me ${staleMe.status} / ${freshAgain.status}`,
  );

  // 거절 이유: 보이지 않는 글자가 섞인 글은 "쓸 수 없는 글자"로, 길이 초과는 "글자 수"로 따로 알려 줌. 보통 기호·이모지는 통과
  // (2026-12-13 변경) 복사해 붙인 글에 섞인 보이지 않는 글자는 거절하지 않고 걸러 낸 뒤 받습니다.
  // 기호를 3~4겹 쓴 이모티콘과 지역 깃발도 받습니다. 7겹 넘게 쌓은 글과 제어 문자는 여전히 거절합니다.
  await resetLimits();
  const tearFace = `(${cp(0xb4, 0x2022, 0x325, 0x325, 0x325, 0x3c9, 0x2022, 0x325, 0x325, 0x325)})`;
  const cryFace = `( ${cp(0x2c3, 0x323, 0x323, 0x325, 0x1dc4, 0x2313, 0x2c2, 0x323, 0x323, 0x325, 0x1dc5)} )`;
  const englandFlag = cp(0x1f3f4, 0xe0067, 0xe0062, 0xe0065, 0xe006e, 0xe0067, 0xe007f);
  const pastedText = await write(c.jar, 'POST', '/api/guestbook', { body: `붙여${cp(0x200b)} 넣은${cp(0xad, 0x200e, 0x202e)} 글${cp(0x3164)}빈칸${cp(0xe0041)} ${englandFlag} ${tearFace} ${cryFace}`, turnstile: 'good-token' });
  const pastedStored = (await call('GET', '/api/guestbook', { jar: c.jar })).data.data.items.find((item) => item.id === pastedText.data?.data?.id)?.body;
  const pastedExpected = `붙여 넣은 글 빈칸 ${englandFlag} ${tearFace} ${cryFace}`.normalize('NFC');
  if (pastedText.data?.data?.id) await write(c.jar, 'DELETE', `/api/guestbook/${pastedText.data.data.id}`);
  const stackedText = await write(c.jar, 'POST', '/api/guestbook', { body: `장식 a${cp(0x301, 0x301, 0x301, 0x301, 0x301, 0x301, 0x301, 0x301)} 글`, turnstile: 'good-token' });
  const controlText = await write(c.jar, 'POST', '/api/guestbook', { body: `제어${cp(0x01)}문자`, turnstile: 'good-token' });
  const longText = await write(c.jar, 'POST', '/api/guestbook', { body: '가'.repeat(301), turnstile: 'good-token' });
  const blankText = await write(c.jar, 'POST', '/api/guestbook', { body: ` ${cp(0x200b, 0x3164)} `, turnstile: 'good-token' });
  const symbolText = await write(c.jar, 'POST', '/api/guestbook', { body: `화이팅 ♡★→ ㅋㅋ ^^ ~!? ${cp(0x1fae1)}${cp(0x2764, 0xfe0f)}${cp(0x1f1f0, 0x1f1f7)}${cp(0x1f44d, 0x1f3fd)}`, turnstile: 'good-token' });
  if (symbolText.data?.data?.id) await write(c.jar, 'DELETE', `/api/guestbook/${symbolText.data.data.id}`);
  check(
    'V10 복사해 붙인 글의 보이지 않는 글자는 걸러 내고 받음(이모티콘·지역 깃발 포함). 7겹 넘게 쌓은 글·제어 문자는 bad_chars, 길이 초과·빈 글은 invalid',
    pastedText.status === 201 && pastedStored === pastedExpected && stackedText.status === 400 && stackedText.data.error === 'bad_chars' && controlText.status === 400 && controlText.data.error === 'bad_chars' &&
      longText.status === 400 && longText.data.error === 'invalid' && blankText.status === 400 && blankText.data.error === 'invalid' && symbolText.status === 201,
    `${pastedText.status} ${JSON.stringify(pastedStored)} / ${stackedText.data?.error}/${controlText.data?.error}/${longText.data?.error}/${blankText.data?.error}/${symbolText.status}`,
  );

  // 주인 표시를 다른 계정으로 옮기면, 전 주인 계정은 주인 이름을 계속 쓰지 못함
  const ownerMoved = await call('POST', '/api/admin/owner', { jar: hashNick.jar, headers: ownerHeaders, json: {} });
  const formerOwner = (await call('GET', '/api/me', { jar: c.jar })).data.data.user;
  const movedItems = (await call('GET', '/api/guestbook')).data.data.items;
  check('M19 주인 표시를 옮기면 전 주인 계정의 주인 이름이 기본 이름으로 돌아가고 배지도 사라짐', ownerMoved.status === 200 && formerOwner.nickname === '방문자' && movedItems.find((item) => item.id === cPost.data?.data?.id)?.owner === false, `${ownerMoved.status} ${formerOwner.nickname}`);
  // 주인 표시가 옮겨지면 편지함도 같은 순간에 따라 옮겨짐(전 주인의 열려 있던 세션으로는 더 읽을 수 없음)
  const formerInbox = [await call('GET', '/api/inbox', { jar: c.jar }), await call('GET', `/api/inbox/${inboxId}`, { jar: c.jar })];
  const newInbox = await call('GET', `/api/inbox/${inboxId}`, { jar: hashNick.jar });
  check(
    'IB5 주인 표시를 옮기면 전 주인 계정의 세션으로는 편지함이 바로 닫히고, 새 주인 계정에게 열림',
    formerInbox.every((r) => r.status === 403 && !r.text.includes('편지함')) && formerOwner.owner === false && newInbox.status === 200 && newInbox.data.data.body.startsWith(inboxSecret),
    `${formerInbox.map((r) => r.status).join(',')} / ${newInbox.status}`,
  );

  // ----- 2차 재공격: 다른 사이트가 방문자의 브라우저로 요청을 보내 그 방문자의 IP 한도를 채우기 -----
  const victimIp = '203.0.113.90';
  const asCrossImage = { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'no-cors', 'sec-fetch-dest': 'image' };
  const poison = await inBatches(200, () => call('GET', '/api/config', { ip: victimIp, headers: asCrossImage }));
  const poisonBack = await inBatches(40, () => call('GET', `/api/auth/kakao/callback?code=x&state=${'A'.repeat(43)}`, { ip: victimIp, headers: asCrossImage }));
  const victimRead = await call('GET', '/api/guestbook', { ip: victimIp });
  mock.nextUser.kakao = { id: 4700000 + (RUN % 1000000), nickname: '피해자' };
  const victimStart = await call('GET', '/api/auth/kakao/start', { ip: victimIp, jar: new Jar() });
  check(
    'X7 다른 사이트가 방문자 브라우저로 보낸 요청 240개는 모두 거부되고, 그 방문자의 한도를 깎지 않음',
    poison.every((r) => r.status === 403) && poisonBack.every((r) => r.status === 403) && victimRead.status === 200 && victimStart.status === 302 && (victimStart.location || '').startsWith(MOCK),
    `${poison[0].status}/${poisonBack[0].status}/${victimRead.status}/${victimStart.location?.slice(0, 30)}`,
  );
  const asCrossNav = { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document' };
  // Node의 fetch는 sec-fetch-mode를 자기 값으로 덮어쓰므로, 이 두 요청은 헤더를 그대로 보내는 방식으로 보냅니다.
  const rawGet = (path, headers) =>
    new Promise((resolve, reject) => {
      const request = http.request(BASE + path, { method: 'GET', headers: { ...headers, 'cf-connecting-ip': victimIp } }, (response) => {
        response.resume();
        response.on('end', () => resolve({ status: response.statusCode, location: response.headers.location ?? null }));
      });
      request.on('error', reject);
      request.end();
    });
  const navApi = await rawGet('/api/guestbook', asCrossNav);
  const navBack = await rawGet(`/api/auth/kakao/callback?code=x&state=${'A'.repeat(43)}`, asCrossNav);
  const sameSiteFetch = await call('GET', '/api/me', { ip: victimIp, headers: { 'sec-fetch-site': 'same-site', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty' } });
  check('X8 다른 사이트에서 페이지 이동으로 들어오는 것은 로그인 콜백만 받음 (API 주소·같은 도메인의 다른 주소는 거부)', navApi.status === 403 && navBack.status === 302 && navBack.location === '/login?error=state' && sameSiteFetch.status === 403, `${navApi.status}/${navBack.status} ${navBack.location}/${sameSiteFetch.status}`);

  // 관리자 목록: 500개를 넘어도 끝까지 이어 볼 수 있음
  sql("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 520) INSERT INTO guestbook (id, user_id, body, created_at) SELECT printf('PAGE%018d', i), (SELECT id FROM users LIMIT 1), 'page ' || i, 1700000000 + i FROM n");
  const pagedIds = new Set();
  let pageCursor = null;
  let pageCount = 0;
  let firstPageSize = 0;
  do {
    const res = await call('GET', `/api/admin/guestbook${pageCursor ? `?cursor=${encodeURIComponent(pageCursor)}` : ''}`, { headers: adminHeaders(validJwt) });
    const data = res.data?.data ?? { items: [], nextCursor: null };
    if (pageCount === 0) firstPageSize = data.items.length;
    for (const item of data.items) pagedIds.add(item.id);
    pageCursor = data.nextCursor;
    pageCount += 1;
  } while (pageCursor && pageCount < 30);
  sql("DELETE FROM guestbook WHERE id LIKE 'PAGE%'");
  const pagedSeen = [...pagedIds].filter((id) => id.startsWith('PAGE')).length;
  check('M17 관리자 목록은 50개씩 끝까지 이어 볼 수 있음 (520개 모두 보임)', firstPageSize === 50 && pagedSeen === 520, `첫 쪽 ${firstPageSize}, 본 것 ${pagedSeen}, ${pageCount}쪽`);

  // 로그아웃·계정 삭제
  const outJar = viaKakao.jar;
  const outCookie = outJar.cookies.get('sid');
  const out = await write(outJar, 'POST', '/api/auth/logout', {});
  const reuseOut = new Jar();
  reuseOut.cookies.set('sid', outCookie);
  check('D1 로그아웃하면 그 세션 값은 다시 쓸 수 없음', out.status === 200 && (await call('GET', '/api/me', { jar: reuseOut })).data.data.user === null);
  check('D4 로그아웃하면 같은 계정의 다른 기기 세션도 끊김', (await call('GET', '/api/me', { jar: b.jar })).data.data.user === null);
  const delNoToken = await call('DELETE', '/api/me', { jar });
  // 계정 삭제도 방금 로그인한 세션에서만 됩니다(로그인해 둔 브라우저를 다른 사이트가 조종해 지우는 것 방지).
  sql('UPDATE sessions SET created_at = created_at - 3600');
  const delStale = await write(jar, 'DELETE', '/api/me');
  sql('UPDATE sessions SET created_at = created_at + 3600');
  check('D5 로그인한 지 오래된 세션으로는 계정을 삭제할 수 없음', delStale.status === 403 && delStale.data.error === 'relogin' && (await call('GET', '/api/me', { jar })).data.data.user !== null, `${delStale.status} ${delStale.data?.error}`);
  const del = await write(jar, 'DELETE', '/api/me');
  const goneJar = new Jar();
  goneJar.cookies.set('sid', relog.jar.cookies.get('sid') ?? 'x');
  const afterDelete = (await call('GET', '/api/guestbook')).data.data.items;
  const adminAfter = await call('GET', '/api/admin/letters', { headers: adminHeaders(validJwt) });
  const aPostIds = [post1.data.data.id, post2.data.data.id, post3.data.data.id];
  const aLetterIds = [openLetter.data.data.id, sealedLetter.data.data.id];
  const left = sql(`SELECT (SELECT count(*) FROM identities WHERE provider_uid = '${kakaoA.id}') AS ids, (SELECT count(*) FROM letters WHERE id IN ('${aLetterIds.join("','")}')) AS letters, (SELECT count(*) FROM guestbook WHERE id IN ('${aPostIds.join("','")}')) AS posts`);
  check('D2 계정 삭제는 CSRF 토큰이 있어야 함', delNoToken.status === 403 && del.status === 200, `${delNoToken.status}/${del.status}`);
  check(
    'D3 삭제하면 글·편지·로그인 방식·세션이 모두 사라짐',
    !afterDelete.some((item) => aPostIds.includes(item.id)) && !adminAfter.data.data.items.some((item) => aLetterIds.includes(item.id)) && /"ids":\s*0/.test(left) && /"letters":\s*0/.test(left) && /"posts":\s*0/.test(left) && (await call('GET', '/api/me', { jar: goneJar })).data.data.user === null,
    left.replace(/\s+/g, ' ').slice(0, 200),
  );

  // 카카오 연결 해제 웹훅: 실제로 떠 있는 서버에서 서명 검증과 삭제가 이어지는지
  await resetLimits();
  const hookUser = { id: 3000000 + (RUN % 1000000), nickname: '연결끊을사람' };
  const hooked = await login('kakao', hookUser);
  const hookClientId = new URL(hooked.start.location).searchParams.get('client_id');
  const hookPost = await write(hooked.jar, 'POST', '/api/guestbook', { body: '곧 지워질 글', turnstile: 'good-token' });
  const setFor = (uid, options) =>
    mintJwt(
      {
        iss: 'https://kauth.kakao.com',
        aud: hookClientId,
        sub: String(uid),
        iat: Math.floor(Date.now() / 1000),
        toe: Math.floor(Date.now() / 1000),
        jti: randomBytes(8).toString('hex'),
        events: { 'https://schemas.openid.net/secevent/oauth/event-type/user-unlinked': { subject: { subject_type: 'iss-sub', iss: 'https://kauth.kakao.com', sub: String(uid) }, reason: 'UNLINK_FROM_APPS' } },
      },
      { header: { alg: 'RS256', kid: 'test-key-1', typ: 'secevent+jwt' }, ...options },
    );
  const sendHook = (token) => call('POST', '/api/webhooks/kakao', { origin: null, body: token, headers: { 'content-type': 'application/secevent+jwt' } });
  const hookForged = await sendHook(setFor(hookUser.id, { key: otherKeys.privateKey }));
  const hookAsLoginToken = await sendHook(setFor(hookUser.id, { header: { alg: 'RS256', kid: 'test-key-1', typ: 'JWT' } }));
  // 모르는 키 번호는 "가짜"(400)가 아니라 "지금은 확인할 수 없음"(503)으로 답합니다(카카오가 키를 막 바꿨을 수도 있으므로).
  const hookUnknownKey = await sendHook(setFor(hookUser.id, { key: otherKeys.privateKey, header: { alg: 'RS256', kid: 'no-such-key', typ: 'secevent+jwt' } }));
  const hookStillThere = (await call('GET', '/api/me', { jar: hooked.jar })).data?.data?.user?.nickname;
  check(
    'W2 남의 키로 서명한 웹훅 토큰(400)·모르는 키 번호(503)·로그인용 토큰 모양(400)은 처리되지 않고 계정은 그대로',
    hookForged.status === 400 && hookForged.data?.err === 'invalid_key' && hookUnknownKey.status === 503 && hookAsLoginToken.status === 400 && hookStillThere === hookUser.nickname && hookPost.status === 201,
    `${hookForged.status}:${hookForged.text.slice(0, 60)} / ${hookUnknownKey.status} / ${hookAsLoginToken.status} / ${hookStillThere}`,
  );
  const hookReal = await sendHook(setFor(hookUser.id));
  const hookGone = (await call('GET', '/api/me', { jar: hooked.jar })).data?.data?.user;
  const hookLeft = scalar(`SELECT (SELECT count(*) FROM identities WHERE provider_uid = '${hookUser.id}') + (SELECT count(*) FROM guestbook WHERE body = '곧 지워질 글') AS n`);
  check('W3 카카오가 서명한 연결 해제 알림: 202, 그 사람의 계정·글·세션이 삭제됨', hookReal.status === 202 && hookReal.text === '' && hookGone === null && hookLeft === 0, `${hookReal.status} ${JSON.stringify(hookGone)} ${hookLeft}`);

  // 보안 기록
  await pause(300);
  const events = sql('SELECT type, count(*) AS n FROM security_events GROUP BY type');
  const expectedEvents = ['login_failed', 'csrf_rejected', 'rate_limited', 'bot_check_failed', 'admin_denied', 'account_deleted', 'identity_linked', 'identity_unlinked', 'owner_set', 'webhook_rejected'];
  check('G1 보안 사건이 기록됨 (로그인 실패, CSRF 거부, 횟수 초과, 봇 검사 실패, 관리자 거부, 계정 삭제, 로그인 방식 연결·해제, 주인 지정, 웹훅 거부)', expectedEvents.every((type) => events.includes(type)), events.replace(/\s+/g, ' ').slice(0, 400));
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
