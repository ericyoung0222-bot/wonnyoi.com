// 관리자 확인. Cloudflare Access가 붙여 주는 서명된 토큰(JWT)을 Worker가 직접 검증합니다.
// Access가 앞에서 한 번 막고, 여기서 한 번 더 막는 이중 구조입니다.
import { forbidden } from './errors.js';
import { fromB64url, now } from './util.js';

const decoder = new TextDecoder();
const KEY_TTL = 3600;
let cached = { url: '', at: 0, keys: [] };
let lastForcedRefresh = 0;

// 로컬 테스트 전용: 기억해 둔 공개키를 비웁니다.
export function resetAccessCacheForTests() {
  cached = { url: '', at: 0, keys: [] };
  lastForcedRefresh = 0;
}

function certsUrl(env) {
  const dev = !String(env.APP_ORIGIN).startsWith('https://');
  // 주소 바꿔치기는 로컬 개발에서만 허용합니다.
  if (dev && env.ACCESS_CERTS_URL) return String(env.ACCESS_CERTS_URL);
  return `${String(env.ACCESS_TEAM_DOMAIN).replace(/\/$/, '')}/cdn-cgi/access/certs`;
}

async function loadKeys(env, force = false) {
  const url = certsUrl(env);
  if (!force && cached.url === url && now() - cached.at < KEY_TTL && cached.keys.length > 0) return cached.keys;
  const response = await fetch(url, { signal: AbortSignal.timeout(8000) });
  if (!response.ok) throw forbidden();
  const data = await response.json();
  const keys = Array.isArray(data?.keys) ? data.keys : [];
  cached = { url, at: now(), keys };
  return keys;
}

function parsePart(text) {
  try {
    const value = JSON.parse(decoder.decode(fromB64url(text)));
    return value && typeof value === 'object' ? value : null;
  } catch {
    return null;
  }
}

// 통과하면 관리자 이메일을 돌려주고, 하나라도 어긋나면 403입니다.
export async function requireAdmin(env, request) {
  const team = String(env.ACCESS_TEAM_DOMAIN || '').replace(/\/$/, '');
  const audience = String(env.ACCESS_AUD || '');
  const adminEmail = String(env.ADMIN_EMAIL || '').trim().toLowerCase();
  if (!team || !audience || !adminEmail) throw forbidden();

  const token = request.headers.get('cf-access-jwt-assertion') || '';
  const parts = token.split('.');
  if (token.length > 4096 || parts.length !== 3) throw forbidden();

  const header = parsePart(parts[0]);
  const payload = parsePart(parts[1]);
  // 알고리즘은 RS256만 받습니다('none'이나 다른 알고리즘으로 바꿔치기 방지).
  if (!header || !payload || header.alg !== 'RS256' || typeof header.kid !== 'string') throw forbidden();

  let jwk = (await loadKeys(env)).find((key) => key.kid === header.kid);
  // 모르는 키 번호가 와도 공개키를 다시 받는 것은 1분에 한 번까지만 합니다(가짜 토큰으로 바깥 요청을 유발하는 것 방지).
  if (!jwk && now() - lastForcedRefresh >= 60) {
    lastForcedRefresh = now();
    jwk = (await loadKeys(env, true)).find((key) => key.kid === header.kid);
  }
  if (!jwk || jwk.kty !== 'RSA') throw forbidden();

  let valid = false;
  try {
    const key = await crypto.subtle.importKey(
      'jwk',
      { kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RS256', ext: true },
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify'],
    );
    valid = await crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5',
      key,
      fromB64url(parts[2]),
      new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
    );
  } catch {
    valid = false;
  }
  if (!valid) throw forbidden();

  const current = now();
  const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (payload.iss !== team) throw forbidden();
  if (!audiences.includes(audience)) throw forbidden();
  // 사람이 로그인해서 받은 앱용 토큰만 받습니다(전체 세션용 'org' 토큰이나 서비스 토큰은 거부).
  if (payload.type !== 'app') throw forbidden();
  if (typeof payload.exp !== 'number' || payload.exp <= current) throw forbidden();
  // nbf가 있으면 반드시 숫자여야 합니다(글자로 넣어 검사를 건너뛰지 못하게).
  if (payload.nbf !== undefined && (typeof payload.nbf !== 'number' || payload.nbf > current + 60)) throw forbidden();
  // 이메일은 공백 없는 보통 글자여야 하고, 앞뒤를 다듬지 않고 비교합니다.
  if (typeof payload.email !== 'string' || !/^[\x21-\x7e]{3,254}$/.test(payload.email) || payload.email.toLowerCase() !== adminEmail) throw forbidden();

  return { email: adminEmail };
}
