// 방명록·편지·계정·관리자 화면이 함께 쓰는 도구.
// HTML 문자열을 쓰지 않고 요소를 하나씩 만들어 넣습니다(innerHTML 금지, Trusted Types 강제).
import { ERROR_MESSAGES } from './messages.js';

const root = document.documentElement;

// 다른 사이트의 프레임 안에서는 아무것도 보여 주지 않고 멈춥니다.
if (window.top !== window.self) {
  root.classList.add('is-framed');
  throw new Error('다른 사이트 안(iframe)에서는 표시하지 않아요');
}
root.classList.add('js');

/* ---------- 요소 만들기 ---------- */

export function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = String(text);
  return node;
}

// { ko, en } 이면 두 언어를 모두 넣고(CSS가 하나만 보여 줌), 글자면 그대로 넣습니다.
export function fill(node, value) {
  node.replaceChildren();
  if (value && typeof value === 'object') {
    const ko = el('span', 't-ko', value.ko ?? '');
    const en = el('span', 't-en', value.en ?? '');
    en.lang = 'en';
    node.append(ko, en);
  } else {
    node.textContent = value == null ? '' : String(value);
  }
  return node;
}

export const t = (ko, en) => ({ ko, en });
export const $ = (name, scope = document) => scope.querySelector(`[data-js="${name}"]`);

/* ---------- 언어 ---------- */

const LANGS = ['ko', 'en'];

function savedLang() {
  try {
    const value = window.localStorage.getItem('lang');
    return LANGS.includes(value) ? value : 'ko';
  } catch {
    return 'ko';
  }
}

function setLang(lang, save) {
  root.dataset.lang = lang;
  root.lang = lang;
  const button = $('lang-toggle');
  if (button) button.setAttribute('aria-label', lang === 'ko' ? 'Switch to English' : '한국어로 보기');
  if (!save) return;
  try {
    window.localStorage.setItem('lang', lang);
  } catch {
    // 저장이 막힌 브라우저에서는 이번 방문 동안만 적용됩니다.
  }
}

setLang(savedLang(), false);
$('lang-toggle')?.addEventListener('click', () => setLang(root.dataset.lang === 'en' ? 'ko' : 'en', true));

/* ---------- 서버 요청 ---------- */

export class ApiError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

let csrfToken = null;
let mePromise = null;

// 로그인 상태를 한 번만 물어보고 기억합니다. 응답에는 쓰기 요청에 필요한 CSRF 토큰이 함께 옵니다.
export function loadMe(force = false) {
  if (!mePromise || force) {
    mePromise = api('GET', '/api/me').then((data) => {
      csrfToken = data.csrf ?? null;
      return data.user;
    });
  }
  return mePromise;
}

export async function api(method, path, body, extraHeaders = {}) {
  const headers = { Accept: 'application/json', ...extraHeaders };
  const init = { method, headers, credentials: 'same-origin', cache: 'no-store', redirect: 'error' };
  if (method !== 'GET') {
    if (!csrfToken && !path.startsWith('/api/admin/')) await loadMe();
    if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body ?? {});
  }
  let response;
  try {
    response = await fetch(path, init);
  } catch {
    throw new ApiError(0, 'network');
  }
  let payload = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }
  if (!response.ok || !payload || payload.ok !== true) {
    throw new ApiError(response.status, typeof payload?.error === 'string' ? payload.error : 'server');
  }
  return payload.data ?? null;
}

export const errorText = (error) => ERROR_MESSAGES[error?.code] ?? ERROR_MESSAGES.server;

/* ---------- 화면 조각 ---------- */

// 안내·오류 한 줄. kind: 'error' | 'ok' | 'info'
export function showStatus(node, message, kind = 'info') {
  if (!node) return;
  if (!message) {
    node.hidden = true;
    node.replaceChildren();
    return;
  }
  fill(node, message);
  node.className = `status is-${kind}`;
  node.hidden = false;
}

const dateFormat = new Intl.DateTimeFormat('ko-KR', { timeZone: 'Asia/Seoul', year: 'numeric', month: '2-digit', day: '2-digit' });
const timeFormat = new Intl.DateTimeFormat('ko-KR', { timeZone: 'Asia/Seoul', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false });

export const formatDate = (seconds) => dateFormat.format(new Date(seconds * 1000));
export const formatTime = (seconds) => timeFormat.format(new Date(seconds * 1000));

// 맨 위 줄의 로그인 상태 표시. 로그인했으면 닉네임(계정 화면 링크), 아니면 로그인 링크.
export async function renderAccountLink() {
  const slot = $('account-link');
  if (!slot) return null;
  let user = null;
  try {
    user = await loadMe();
  } catch {
    user = null;
  }
  const link = el('a', 'nav__link');
  if (user) {
    link.href = '/account';
    link.textContent = user.nickname;
  } else {
    link.href = `/login?next=${encodeURIComponent(window.location.pathname)}`;
    fill(link, t('로그인', 'Sign in'));
  }
  slot.replaceChildren(link);
  return user;
}

// 글자 수 세기(붙여 넣은 이모지도 한 글자로). 남은 글자 수를 counter에 보여 줍니다.
export function bindCounter(input, counter, max) {
  const update = () => {
    const length = [...input.value.trim()].length;
    counter.textContent = `${length} / ${max}`;
    counter.classList.toggle('is-over', length > max);
  };
  input.addEventListener('input', update);
  update();
  return update;
}

/* ---------- 자동 입력 방지 (Turnstile) ---------- */

// 위젯을 그리고, 지금 받은 토큰을 돌려주는 함수와 다시 받는 함수를 돌려줍니다.
export async function mountTurnstile(container) {
  const config = await api('GET', '/api/config');
  if (!config.turnstileSiteKey || !container) return { token: () => null, reset: () => {} };
  const ready = await new Promise((resolve) => {
    let tries = 0;
    const timer = window.setInterval(() => {
      tries += 1;
      if (window.turnstile?.render) {
        window.clearInterval(timer);
        resolve(true);
      } else if (tries > 100) {
        window.clearInterval(timer);
        resolve(false);
      }
    }, 100);
  });
  if (!ready) return { token: () => null, reset: () => {} };
  let current = null;
  const id = window.turnstile.render(container, {
    sitekey: config.turnstileSiteKey,
    language: root.lang === 'en' ? 'en' : 'ko',
    theme: 'auto',
    size: 'flexible',
    callback: (value) => {
      current = value;
    },
    'expired-callback': () => {
      current = null;
    },
    'error-callback': () => {
      current = null;
    },
  });
  return {
    token: () => current,
    reset: () => {
      current = null;
      window.turnstile.reset(id);
    },
  };
}
