// 공통 도구: 난수·해시·암호화, 요청 본문 읽기, 입력 검증, 쿠키, 응답 헤더.
import { HttpError, invalid, tooLarge, unsupported } from './errors.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const now = () => Math.floor(Date.now() / 1000);

/* ---------- 인코딩 ---------- */

export function b64url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromB64url(text) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) throw invalid();
  const padded = text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/* ---------- 난수·해시 ---------- */

export function randomToken(byteLength) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return b64url(bytes);
}

// 글·사용자 ID: 128비트 난수(22자). 순번을 쓰지 않아 추측할 수 없습니다.
export const newId = () => randomToken(16);
export const isId = (value) => typeof value === 'string' && /^[A-Za-z0-9_-]{22}$/.test(value);

export async function sha256Hex(text) {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function hmac(secret, text) {
  const key = await crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64url(new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(text))));
}

// 길이가 같은 두 문자열을 걸리는 시간이 같게 비교합니다.
export function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/* ---------- 편지 본문 암호화 (AES-256-GCM) ---------- */

async function letterKey(env) {
  const raw = fromB64url(String(env.LETTER_KEY || '').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''));
  if (raw.length !== 32) throw new Error('LETTER_KEY must be 32 bytes');
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

// aad에는 편지 ID와 보낸 사람 ID를 넣어, 암호문을 다른 행으로 옮겨 붙일 수 없게 합니다.
export async function encryptText(env, plain, aad) {
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const key = await letterKey(env);
  const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode(aad) }, key, encoder.encode(plain));
  return { iv: b64url(iv), data: b64url(new Uint8Array(data)) };
}

export async function decryptText(env, ivText, dataText, aad) {
  const key = await letterKey(env);
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromB64url(ivText), additionalData: encoder.encode(aad) },
    key,
    fromB64url(dataText),
  );
  return decoder.decode(plain);
}

/* ---------- 요청 본문 ---------- */

export const MAX_BODY_BYTES = 16 * 1024;

// JSON 객체만 받습니다. 크기는 헤더와 실제 읽은 양 둘 다로 제한합니다.
export async function readJson(request, maxBytes = MAX_BODY_BYTES) {
  const type = request.headers.get('content-type') || '';
  if (!/^application\/json\s*(;|$)/i.test(type)) throw unsupported();
  const declared = Number(request.headers.get('content-length') || 0);
  if (!Number.isFinite(declared) || declared > maxBytes) throw tooLarge();
  if (!request.body) throw invalid();

  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw tooLarge();
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }

  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw invalid();
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) throw invalid();
  return parsed;
}

/* ---------- 입력 검증 ---------- */

// 받지 않는 글자(코드 번호 범위): 제어 문자, 글자 방향을 뒤집는 문자, 보이지 않는 채움 문자.
// 눈에 보이지 않는 글자라서 소스에 직접 적지 않고 번호로 적습니다.
const FORBIDDEN_RANGES = [
  [0x00, 0x08], [0x0b, 0x0c], [0x0e, 0x1f], [0x7f, 0x9f], [0xad, 0xad], [0x61c, 0x61c],
  [0x115f, 0x1160], [0x17b4, 0x17b5], [0x180e, 0x180e], [0x200b, 0x200c], [0x200e, 0x200f],
  [0x202a, 0x202e], [0x2060, 0x2064], [0x2066, 0x206f], [0x3164, 0x3164], [0xfeff, 0xfeff],
  [0xffa0, 0xffa0], [0xfff9, 0xfffb],
];

export function hasForbiddenChar(text) {
  for (const char of text) {
    const code = char.codePointAt(0);
    if (FORBIDDEN_RANGES.some(([from, to]) => code >= from && code <= to)) return true;
  }
  return false;
}
// 글자 위에 겹쳐 쌓이는 결합 문자가 3개 이상 이어지면 받지 않습니다(옆 글을 덮는 장난 방지).
const STACKED_MARKS = /\p{M}{3,}/u;
// 눈에 보이는 글자가 하나는 있어야 합니다.
const VISIBLE_CHAR = /[^\p{M}\p{Cf}\p{Z}\s]/u;

// 허용한 필드 하나를 글자로 읽습니다. 다른 필드는 아예 보지 않습니다.
export function readText(source, field, { min = 1, max, multiline = false }) {
  const raw = Object.prototype.hasOwnProperty.call(source, field) ? source[field] : undefined;
  if (typeof raw !== 'string') throw invalid();
  if (raw.length > max * 4 + 64) throw invalid();
  let text = raw.normalize('NFC').replace(/\r\n?/g, '\n');
  if (multiline) {
    // 줄마다 양끝 공백을 없앤 뒤 빈 줄은 한 줄까지만 남깁니다(공백만 있는 줄도 빈 줄로 봅니다).
    text = text.split('\n').map((line) => line.replace(/\s+/g, ' ').trim()).join('\n').replace(/\n{3,}/g, '\n\n');
  } else {
    text = text.replace(/\s+/g, ' ');
  }
  text = text.trim();
  if (hasForbiddenChar(text) || STACKED_MARKS.test(text) || !VISIBLE_CHAR.test(text)) throw invalid();
  const length = [...text].length;
  if (length < min || length > max) throw invalid();
  return text;
}

// 'YYYY-MM-DD'(한국 날짜)를 그날 0시의 초 단위 시각으로 바꿉니다. 내일부터 3년 안만 허용합니다.
export function readOpenDate(source, field) {
  const raw = Object.prototype.hasOwnProperty.call(source, field) ? source[field] : null;
  if (raw === null || raw === undefined || raw === '') return null;
  if (typeof raw !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(raw)) throw invalid();
  const [year, month, day] = raw.split('-').map(Number);
  const utc = Date.UTC(year, month - 1, day);
  const check = new Date(utc);
  if (check.getUTCFullYear() !== year || check.getUTCMonth() !== month - 1 || check.getUTCDate() !== day) throw invalid();
  const at = Math.floor(utc / 1000) - 9 * 3600;
  const current = now();
  if (at <= current || at > current + 3 * 366 * 86400) throw invalid();
  return at;
}

// 로그인 뒤 돌아갈 주소. 이 사이트 안의 경로만 허용합니다(다른 사이트로 넘기기 방지).
export function safeNextPath(value) {
  if (typeof value !== 'string' || value.length > 200) return '/';
  if (!/^\/[A-Za-z0-9\-._~/]*$/.test(value)) return '/';
  if (value.startsWith('//') || value.includes('/../') || value.includes('/./') || value.startsWith('/api/')) return '/';
  return value;
}

/* ---------- 쿠키 ---------- */

export function cookieConfig(env) {
  const secure = String(env.APP_ORIGIN).startsWith('https://');
  // __Host- 접두사: Secure, Path=/, Domain 없음이 강제되어 서브도메인이 쿠키를 덮어쓸 수 없습니다.
  return { secure, sid: secure ? '__Host-sid' : 'sid', oauth: secure ? '__Host-oauth' : 'oauth' };
}

export function readCookie(request, name) {
  const header = request.headers.get('cookie') || '';
  for (const part of header.split(';')) {
    // 이름은 글자 그대로 비교합니다. 앞의 일반 공백만 떼고 특수 공백은 떼지 않습니다
    // (특수 공백을 붙여 심은 가짜 __Host- 쿠키를 진짜로 읽지 않기 위해서입니다).
    const item = part.replace(/^[ \t]+/, '');
    const index = item.indexOf('=');
    if (index < 0) continue;
    if (item.slice(0, index) === name) return item.slice(index + 1).replace(/[ \t]+$/, '');
  }
  return null;
}

export function buildCookie(env, name, value, maxAge) {
  const { secure } = cookieConfig(env);
  return `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;
}

/* ---------- 응답 ---------- */

// 모든 응답에 붙이는 보안 헤더. 정적 파일에는 public/_headers와 Cloudflare 규칙이 같은 값을 붙입니다.
export function securityHeaders(env) {
  const headers = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=(), browsing-topics=()',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
  };
  if (String(env.APP_ORIGIN).startsWith('https://')) {
    headers['Strict-Transport-Security'] = 'max-age=15552000; includeSubDomains';
  }
  return headers;
}

export function json(env, body, status = 200, extraHeaders = []) {
  const headers = new Headers({
    ...securityHeaders(env),
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  });
  for (const [name, value] of extraHeaders) headers.append(name, value);
  return new Response(JSON.stringify(body), { status, headers });
}

export function redirect(env, location, cookies = []) {
  const headers = new Headers({ ...securityHeaders(env), Location: location, 'Cache-Control': 'no-store' });
  for (const cookie of cookies) headers.append('Set-Cookie', cookie);
  return new Response(null, { status: 302, headers });
}

export function errorResponse(env, error) {
  if (error instanceof HttpError) return json(env, { ok: false, error: error.code }, error.status);
  return json(env, { ok: false, error: 'server' }, 500);
}

/* ---------- 접속 주소(IP) ---------- */

// IPv6는 앞 64비트(/64)만 씁니다. 한 사람이 받은 /64 안에서 주소를 바꿔 가며 제한을 피하지 못하게 합니다.
export function ipKey(ip) {
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  if (mapped) return mapped[1];
  if (!ip.includes(':')) return ip;
  const [head, tail = ''] = ip.toLowerCase().split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const groups = ip.includes('::') ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right] : left;
  return `${groups.slice(0, 4).map((group) => group.replace(/^0+(?=.)/, '')).join(':')}::/64`;
}

// IP는 그대로 저장하지 않고, 서버 비밀값과 섞은 해시로만 씁니다.
export async function ipHash(env, request) {
  const ip = request.headers.get('cf-connecting-ip') || 'unknown';
  return (await hmac(String(env.SESSION_SECRET), `ip:${ipKey(ip)}`)).slice(0, 22);
}

export const clientIp = (request) => request.headers.get('cf-connecting-ip') || '';
