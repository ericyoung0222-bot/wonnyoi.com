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

// 제어 문자와 글자 방향을 뒤집는 문자는 받지 않습니다.
const FORBIDDEN_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F‎‏‪-‮⁦-⁩﻿]/;

// 허용한 필드 하나를 글자로 읽습니다. 다른 필드는 아예 보지 않습니다.
export function readText(source, field, { min = 1, max, multiline = false }) {
  const raw = Object.prototype.hasOwnProperty.call(source, field) ? source[field] : undefined;
  if (typeof raw !== 'string') throw invalid();
  if (raw.length > max * 4 + 64) throw invalid();
  let text = raw.normalize('NFC').replace(/\r\n?/g, '\n');
  text = multiline ? text.replace(/[^\S\n]+/g, ' ').replace(/\n{3,}/g, '\n\n') : text.replace(/\s+/g, ' ');
  text = text.trim();
  if (FORBIDDEN_CHARS.test(text)) throw invalid();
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
    const index = part.indexOf('=');
    if (index < 0) continue;
    if (part.slice(0, index).trim() === name) return part.slice(index + 1).trim();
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

// IP는 그대로 저장하지 않고, 서버 비밀값과 섞은 해시로만 씁니다.
export async function ipHash(env, request) {
  const ip = request.headers.get('cf-connecting-ip') || 'unknown';
  return (await hmac(String(env.SESSION_SECRET), `ip:${ip}`)).slice(0, 22);
}

export const clientIp = (request) => request.headers.get('cf-connecting-ip') || '';
