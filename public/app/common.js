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

// 표에 직접 적어 둔 이름만 찾습니다('constructor' 같은 기본 속성 이름이 문구로 나오지 않게).
export const lookup = (table, key) => (typeof key === 'string' && Object.hasOwn(table, key) ? table[key] : undefined);
export const errorText = (error) => lookup(ERROR_MESSAGES, error?.code) ?? ERROR_MESSAGES.server;

// 뒤로 가기로 예전 화면이 그대로 되살아나면(브라우저의 뒤로-앞으로 캐시) 새로 불러옵니다.
// 로그아웃한 뒤에 이전 사람의 닉네임·목록이 다시 보이지 않게 하기 위해서입니다.
window.addEventListener('pageshow', (event) => {
  if (event.persisted) window.location.reload();
});
// 새로 불러오기는 멈출 수 있으므로(느린 연결에서 중지, 스크립트 끔), 캐시에 들어갈 때 화면 내용을 먼저 비웁니다.
window.addEventListener('pagehide', (event) => {
  if (event.persisted) document.body.replaceChildren();
});

// 한 탭에서 로그아웃(또는 계정 삭제)하면 열어 둔 다른 탭도 내용을 비우고 새로 불러옵니다.
let authChannel = null;
try {
  authChannel = new BroadcastChannel('wonnyoi-auth');
  authChannel.addEventListener('message', (event) => {
    if (event.data !== 'out') return;
    document.body.replaceChildren();
    window.location.reload();
  });
} catch {
  authChannel = null;
}

export function announceSignOut() {
  try {
    authChannel?.postMessage('out');
  } catch {
    // 알릴 수 없는 브라우저에서는 다른 탭이 다음에 불러올 때 로그아웃 상태가 됩니다.
  }
}

/* ---------- 되돌릴 수 없는 버튼 ---------- */

// 확인을 기다리는 버튼들. 다른 창으로 갔다 오면 모두 처음 상태로 돌립니다.
const armedButtons = new Set();
const disarmAll = () => {
  for (const disarm of [...armedButtons]) disarm();
};
document.addEventListener('visibilitychange', () => {
  if (document.hidden) disarmAll();
});
window.addEventListener('blur', disarmAll);

// 한 번 누르면 확인 문구로 바뀌고, 아무것도 누르지 않고 잠깐(기본 2초) 기다린 뒤 다시 눌러야 실행됩니다.
// 기다리는 동안 누르면 기다림이 처음부터 다시 시작됩니다. 그래서 더블클릭은 물론, 마우스·키보드·손가락으로
// 계속 연타해도 실행되지 않습니다(다른 사이트가 "빨리 누르세요" 같은 놀이로 유도하는 것을 막음).
// 확인하지 않고 10초가 지나면 처음 상태로 돌아갑니다.
export function confirmClick(button, armedLabel, run, { delay = 2000, timeout = 10000 } = {}) {
  const original = [...button.childNodes].map((node) => node.cloneNode(true));
  let armedAt = 0;
  let lastPress = 0;
  let timer = 0;
  let enableTimer = 0;
  // 지금부터 delay 동안은 "꺼진 것처럼" 보이게 하고, 확인 없이 timeout이 지나면 처음으로 돌립니다.
  const startWait = () => {
    window.clearTimeout(enableTimer);
    window.clearTimeout(timer);
    // 실제로 끄지는 않습니다(끄면 키보드로 쓰는 사람이 버튼의 초점을 잃습니다). 이 동안의 누름은 아래에서 무시됩니다.
    button.setAttribute('aria-disabled', 'true');
    enableTimer = window.setTimeout(() => {
      if (armedAt !== 0) button.removeAttribute('aria-disabled');
    }, delay);
    timer = window.setTimeout(disarm, timeout);
  };
  const disarm = () => {
    window.clearTimeout(timer);
    window.clearTimeout(enableTimer);
    armedButtons.delete(disarm);
    armedAt = 0;
    button.disabled = false;
    button.removeAttribute('aria-disabled');
    button.replaceChildren(...original.map((node) => node.cloneNode(true)));
  };
  // 키를 누르고 있어서 되풀이되는 입력으로는 눌리지 않게 합니다.
  button.addEventListener('keydown', (event) => {
    if (event.repeat) event.preventDefault();
  });
  button.addEventListener('click', async (event) => {
    const pressedAt = Date.now();
    if (armedAt === 0) {
      armedAt = pressedAt;
      lastPress = pressedAt;
      armedButtons.add(disarm);
      fill(button, armedLabel);
      startWait();
      return;
    }
    // 바로 앞의 누름으로부터 충분히 쉬었을 때만 확인으로 칩니다. 아니면 기다림을 다시 시작합니다.
    const quiet = pressedAt - lastPress;
    lastPress = pressedAt;
    if (quiet < delay || event.detail > 1) {
      startWait();
      return;
    }
    window.clearTimeout(timer);
    armedButtons.delete(disarm);
    button.disabled = true;
    try {
      await run();
    } finally {
      if (button.isConnected) disarm();
    }
  });
}

/* ---------- 화면 조각 ---------- */

// 긴 글은 일정 높이에서 자르고 "더 보기"로 펼칩니다. 글 안에서 따로 스크롤되게 두면
// 페이지를 내리던 손이 긴 글마다 붙잡혀서, 긴 글 몇 개로 아래 글을 묻을 수 있습니다.
// 글이 화면에 붙은 뒤에 불러야 높이를 잴 수 있습니다.
export function clampBody(body) {
  if (!body) return;
  if (body.nextElementSibling?.classList.contains('entry__more')) body.nextElementSibling.remove();
  body.classList.remove('is-open');
  if (body.scrollHeight <= body.clientHeight + 1) return;
  const toggle = fill(el('button', 'btn btn--quiet entry__more'), t('더 보기', 'Show more'));
  toggle.type = 'button';
  toggle.addEventListener('click', () => {
    const open = body.classList.toggle('is-open');
    fill(toggle, open ? t('접기', 'Show less') : t('더 보기', 'Show more'));
  });
  body.after(toggle);
}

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

/* ---------- 받은 편지 (관리자 화면과 주인 계정의 편지함이 함께 씀) ---------- */

// 보낸 사람 한 줄. 이름과 표식을 서로 다른 요소에 넣어, 닉네임 안에 '#표식'처럼 보이는 글자를 넣어도 구분됩니다.
//  - name: 편지는 보낼 때의 닉네임, 방명록은 지금 닉네임
//  - mark: 계정마다 고정된 표식. 같은 닉네임을 쓰는 다른 사람을 구분합니다.
//  - 이름은 <bdi>에 넣습니다. 아랍·히브리 글자로 된 닉네임이 옆의 표식 글자 순서를 뒤섞지 못하게 합니다.
export function senderLine(name, mark, nowName, when) {
  const line = el('p', 'entry__time');
  line.append(el('bdi', 'entry__sender', name), el('span', 'entry__mark', ` #${mark}`));
  if (nowName && nowName !== name) line.append(el('span', '', ' (지금 닉네임: '), el('bdi', '', nowName), el('span', '', ')'));
  line.append(el('span', '', ` · ${when}`));
  return line;
}

// 편지 한 통(제목, 보낸 사람, 내용). 내용은 글자로만 넣습니다. 풀 수 없는 편지는 그 사실만 적습니다.
export function letterArticle(letter) {
  const fragment = document.createDocumentFragment();
  fragment.append(el('h2', 'card__name', letter.title));
  fragment.append(senderLine(letter.senderName, letter.sender, letter.nickname, formatTime(letter.createdAt)));
  if (letter.body === null) fragment.append(el('p', 'entry__note', errorText({ code: 'unreadable' }).ko));
  else fragment.append(el('p', 'letter__body', letter.body));
  return fragment;
}

// 주인 계정으로 로그인했을 때만 메뉴에 "받은 편지"를 더합니다.
// 메뉴가 보인다고 편지가 열리는 것은 아닙니다. 편지는 서버가 요청마다 주인 계정인지 다시 확인하고 내줍니다.
export function showInboxLink(user) {
  const slot = $('account-link');
  if (!slot || user?.owner !== true || $('inbox-link')) return;
  const link = fill(el('a', 'nav__link'), t('받은 편지', 'Inbox'));
  link.href = '/inbox';
  link.dataset.js = 'inbox-link';
  slot.before(link);
}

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
  showInboxLink(user);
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
