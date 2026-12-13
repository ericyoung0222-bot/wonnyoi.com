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

// 본문을 정해 둔 크기까지만 읽습니다. 크기는 헤더와 실제 읽은 양 둘 다로 제한합니다.
export async function readBytes(request, maxBytes) {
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
  return bytes;
}

// JSON 객체만 받습니다.
export async function readJson(request, maxBytes = MAX_BODY_BYTES) {
  const type = request.headers.get('content-type') || '';
  if (!/^application\/json\s*(;|$)/i.test(type)) throw unsupported();
  const bytes = await readBytes(request, maxBytes);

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
// 0x2800(점자 빈칸)·0xfffc·0x1d159는 기호로 분류되지만 화면에는 빈칸으로 보입니다.
// 0xe0000~0xe007f(태그 문자)는 보이지 않으면서 결합 문자 사이에 끼워 검사를 피하는 데 쓰입니다.
const FORBIDDEN_RANGES = [
  [0x00, 0x08], [0x0b, 0x0c], [0x0e, 0x1f], [0x7f, 0x9f], [0xad, 0xad], [0x61c, 0x61c],
  [0x115f, 0x1160], [0x17b4, 0x17b5], [0x180e, 0x180e], [0x200b, 0x200c], [0x200e, 0x200f],
  [0x202a, 0x202e], [0x2060, 0x206f], [0x2800, 0x2800], [0x3164, 0x3164],
  // 짝이 없는 대리 문자(surrogate): 저장하면 깨진 글자 3개로 늘어나 글자 수 제한이 어긋납니다.
  [0xd800, 0xdfff],
  [0xfdd0, 0xfdef], [0xfeff, 0xfeff], [0xffa0, 0xffa0], [0xfff0, 0xfffc], [0xfffe, 0xffff],
  [0x1d159, 0x1d159],
  // 태그 문자와 그 뒤의 "보이지 않는" 영역 전체(아직 배정되지 않은 번호 포함).
  [0xe0000, 0xe0fff],
];

export function hasForbiddenChar(text) {
  for (const char of text) {
    const code = char.codePointAt(0);
    if (FORBIDDEN_RANGES.some(([from, to]) => code >= from && code <= to)) return true;
  }
  return false;
}
// 글자 위에 겹쳐 쌓이는 결합 문자가 7개 이상 이어지면 받지 않습니다(수십 겹을 쌓아 옆 글을 덮는 장난 방지).
// 6개까지는 받습니다: 눈물 맺힌 얼굴 같은 흔한 이모티콘이 글자 하나에 기호를 3~4개 겹쳐 씁니다.
// 보이지 않는 서식 문자를 사이에 끼워 피하지 못하게, 서식 문자를 뺀 글자로 검사합니다.
const STACKED_MARKS = /\p{M}{7,}/u;
const FORMAT_CHARS = /\p{Cf}/gu;
// 눈에 보이는 글자(문자·숫자·문장 부호·기호)가 하나는 있어야 합니다.
const VISIBLE_CHAR = /[\p{L}\p{N}\p{P}\p{S}]/u;

// 금지 글자가 없고, 겹쳐 쌓는 글자가 없고, 보이는 글자가 있는지.
export function isCleanText(text) {
  return !hasForbiddenChar(text) && !STACKED_MARKS.test(text.replace(FORMAT_CHARS, '')) && VISIBLE_CHAR.test(text);
}

// 쓰는 사람이 넣은 줄도 모르는 글자는 거절하지 않고 조용히 걸러 냅니다. 메신저·SNS·웹페이지에서 복사한 글에
// 흔히 섞여 있고, 빼고 저장하면 해가 없습니다(저장되는 글에는 여전히 보이지 않는 글자가 없습니다).
const charClass = (ranges) => `[${ranges.map(([from, to]) => `\\u{${from.toString(16)}}-\\u{${to.toString(16)}}`).join('')}]`;
// 빈칸처럼 보이는 글자(한글 채움 문자, 점자 빈칸)는 보통 빈칸으로 바꿉니다.
const BLANK_LOOKING = new RegExp(charClass([[0x115f, 0x1160], [0x2800, 0x2800], [0x3164, 0x3164], [0xffa0, 0xffa0]]), 'gu');
// 폭이 없는 글자(폭 없는 공백, 부드러운 하이픈, 글자 방향 표시, 태그 문자 등)는 없앱니다.
const ZERO_WIDTH = new RegExp(
  charClass([
    [0xad, 0xad], [0x61c, 0x61c], [0x17b4, 0x17b5], [0x180e, 0x180e], [0x200b, 0x200c], [0x200e, 0x200f],
    [0x202a, 0x202e], [0x2060, 0x206f], [0xfeff, 0xfeff], [0xfff9, 0xfffc], [0x1d159, 0x1d159], [0xe0000, 0xe0fff],
  ]),
  'gu',
);
// 지역 깃발 이모지(잉글랜드·스코틀랜드·웨일스 등)는 검은 깃발 뒤에 태그 문자를 붙여 만듭니다. 이 모양일 때만 태그 문자를 둡니다.
const TAG_FLAG = /(\u{1F3F4}[\u{E0030}-\u{E0039}\u{E0061}-\u{E007A}]{1,6}\u{E007F})/u;

// 깃발 이모지는 그대로 두고, 그 밖의 보이지 않는 글자를 걸러 냅니다.
function dropInvisible(text) {
  return text
    .split(TAG_FLAG)
    .map((part, index) => (index % 2 === 1 ? part : part.replace(BLANK_LOOKING, ' ').replace(ZERO_WIDTH, '')))
    .join('');
}
// 검사할 때는 깃발 이모지를 태그 문자가 없는 깃발 하나로 봅니다.
const withoutFlagTags = (text) => text.split(TAG_FLAG).filter((_, index) => index % 2 === 0).join('\u{1F3F4}');

// 허용한 필드 하나를 글자로 읽습니다. 다른 필드는 아예 보지 않습니다.
// strict: 보이지 않는 글자를 걸러 내지 않고, 하나라도 있으면 거절합니다(닉네임용. 이름은 조용히 바꾸지 않습니다).
export function readText(source, field, { min = 1, max, multiline = false, maxLines = 0, strict = false }) {
  const raw = Object.prototype.hasOwnProperty.call(source, field) ? source[field] : undefined;
  if (typeof raw !== 'string') throw invalid();
  if (raw.length > max * 4 + 64) throw invalid();
  let text = (strict ? raw : dropInvisible(raw)).normalize('NFC').replace(/\r\n?/g, '\n');
  if (multiline) {
    // 줄마다 양끝 공백을 없앤 뒤 빈 줄은 한 줄까지만 남깁니다(공백만 있는 줄도 빈 줄로 봅니다).
    text = text.split('\n').map((line) => line.replace(/\s+/g, ' ').trim()).join('\n').replace(/\n{3,}/g, '\n\n');
  } else {
    text = text.replace(/\s+/g, ' ');
  }
  text = text.trim();
  // 걸러 낸 뒤에도 받을 수 없는 글자(여러 겹 쌓은 글자, 제어 문자, 깨진 글자)가 남으면 이유를 따로 알려 줍니다.
  // "글자 수" 문구만으로는 쓰는 사람이 무엇을 고쳐야 할지 알 수 없습니다.
  if (strict) {
    if (!isCleanText(text)) throw invalid();
  } else if (!isCleanText(withoutFlagTags(text))) {
    throw VISIBLE_CHAR.test(text) ? new HttpError(400, 'bad_chars') : invalid();
  }
  const length = [...text].length;
  if (length < min || length > max) throw invalid();
  // 한 글자씩 줄을 바꿔 화면을 길게 차지하는 글을 막습니다.
  if (maxLines > 0 && text.split('\n').length > maxLines) throw new HttpError(400, 'too_many_lines');
  return text;
}

/* ---------- 닉네임 ---------- */

// '#'과 그렇게 보이는 글자(전각·작은 모양, 음악의 올림표 등)는 닉네임에 쓸 수 없습니다.
// 이름 옆에 붙는 계정 표식(#abc123)을 흉내 내지 못하게 합니다.
const NICKNAME_DENY = new RegExp(`[#${String.fromCodePoint(0xff03, 0xfe5f, 0x266f, 0x2317, 0x22d5, 0x2d4c, 0x29e3, 0xa59b, 0x2a33, 0x256a, 0x256b, 0x256c)}]`, 'u');
// 기호 뒤에 16진수 6자리로 끝나는 이름('원영 ※3fa9c1')도 표식 흉내로 봅니다.
const MARK_SHAPED_TAIL = /[^\p{L}\p{N}\s][0-9a-f]{6}$/iu;
// 사이트 주인이나 관리자로 보이는 이름. 주인으로 표시된 계정만 쓸 수 있습니다.
const RESERVED_NAMES = new Set(['신원영', '원영', 'wonyoung', 'shinwonyoung', 'wonnyoi', '주인', '사이트주인', '관리자', '운영자', 'admin', 'administrator']);
// 앞이나 뒤에 다른 글자를 붙여도 막는 이름(예: '신원영님', '사이트 관리자').
// '주인'·'owner'도 여기에 넣어 '원영 (주인)', '이 사이트 주인' 같은 이름을 막습니다.
const RESERVED_PARTS = ['신원영', 'wonnyoi', 'wonyoung', '관리자', '운영자', 'admin', '주인', 'owner'];
// 라틴 글자에 닮은 키릴·그리스 글자를 섞어 같은 이름처럼 보이게 하는 것.
const LATIN = /\p{Script=Latin}/u;
const LOOKALIKE_SCRIPTS = /[\p{Script=Cyrillic}\p{Script=Greek}]/u;

// 비교용 뼈대: 전각·장식 글자를 보통 글자로 바꾸고, 문자와 숫자만 남깁니다.
// 보이지 않는 글자·공백·기호·결합 문자를 끼워 넣어도 같은 이름으로 봅니다.
const skeleton = (text) => text.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '');

export function isReservedName(text) {
  const bare = skeleton(text);
  return RESERVED_NAMES.has(bare) || RESERVED_PARTS.some((part) => bare.startsWith(part) || bare.endsWith(part));
}

export function isValidNickname(text, { owner = false } = {}) {
  const length = [...text].length;
  if (length < 1 || length > 20) return false;
  if (!isCleanText(text) || NICKNAME_DENY.test(text) || MARK_SHAPED_TAIL.test(text)) return false;
  if (LATIN.test(text) && LOOKALIKE_SCRIPTS.test(text)) return false;
  return owner || !isReservedName(text);
}

export function readNickname(source, field, options) {
  const text = readText(source, field, { min: 1, max: 20, strict: true });
  if (!isValidNickname(text, options)) throw new HttpError(400, 'nickname');
  return text;
}

// 로그인 서비스가 준 닉네임을 같은 규칙에 맞게 다듬습니다. 맞출 수 없으면 null(기본 이름을 씁니다).
export function cleanProviderNickname(value) {
  if (typeof value !== 'string' || value.length > 400) return null;
  const kept = [...value.normalize('NFC')].filter((char) => !hasForbiddenChar(char) && !NICKNAME_DENY.test(char)).join('');
  const text = [...kept.replace(/\s+/g, ' ').trim()].slice(0, 20).join('').trim();
  return isValidNickname(text) ? text : null;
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
    if (item.slice(0, index) !== name) continue;
    // 끝의 공백은 정규식 대신 직접 떼어 냅니다(공백 수십만 개를 붙여 계산 시간을 늘리는 공격 방지).
    let end = item.length;
    while (end > index + 1 && (item[end - 1] === ' ' || item[end - 1] === '\t')) end -= 1;
    return item.slice(index + 1, end);
  }
  return null;
}

/* ---------- 쿠키에 담는 암호화된 값 ---------- */

const sealKeys = new Map();

async function sealKey(env, purpose) {
  const id = `${purpose}:${String(env.SESSION_SECRET)}`;
  let key = sealKeys.get(id);
  if (!key) {
    const raw = await crypto.subtle.digest('SHA-256', encoder.encode(`seal:${id}`));
    key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
    if (sealKeys.size > 8) sealKeys.clear();
    sealKeys.set(id, key);
  }
  return key;
}

// 서버만 열 수 있는 값으로 만듭니다(AES-256-GCM). 브라우저는 내용을 읽거나 고칠 수 없습니다.
export async function sealJson(env, purpose, value) {
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode(purpose) }, await sealKey(env, purpose), encoder.encode(JSON.stringify(value)));
  return `v1.${b64url(iv)}.${b64url(new Uint8Array(data))}`;
}

// 열 수 없으면(위조·손상·다른 용도) null.
export async function openJson(env, purpose, text) {
  if (typeof text !== 'string' || text.length > 2048) return null;
  const parts = text.split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') return null;
  try {
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: fromB64url(parts[1]), additionalData: encoder.encode(purpose) },
      await sealKey(env, purpose),
      fromB64url(parts[2]),
    );
    const value = JSON.parse(decoder.decode(plain));
    return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
  } catch {
    return null;
  }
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
// groups=3이면 앞 48비트(/48): 통째로 받은 큰 대역 안에서 /64를 바꿔 가며 피하는 것을 막는 넓은 묶음입니다.
export function ipKey(ip, groupCount = 4) {
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  if (mapped) return mapped[1];
  if (!ip.includes(':')) return ip;
  const [head, tail = ''] = ip.toLowerCase().split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const groups = ip.includes('::') ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right] : left;
  return `${groups.slice(0, groupCount).map((group) => group.replace(/^0+(?=.)/, '')).join(':')}::/${groupCount * 16}`;
}

// IP는 그대로 저장하지 않고, 서버 비밀값과 섞은 해시로만 씁니다.
export async function ipHash(env, request) {
  const ip = request.headers.get('cf-connecting-ip') || 'unknown';
  return (await hmac(String(env.SESSION_SECRET), `ip:${ipKey(ip)}`)).slice(0, 22);
}

// IPv6 주소의 넓은 묶음(/48) 해시. IPv4면 null(따로 묶을 것이 없음).
export async function ipWideHash(env, request) {
  const ip = request.headers.get('cf-connecting-ip') || '';
  const key = ipKey(ip, 3);
  if (!key.endsWith('::/48')) return null;
  return (await hmac(String(env.SESSION_SECRET), `ipw:${key}`)).slice(0, 22);
}

export const clientIp = (request) => request.headers.get('cf-connecting-ip') || '';
