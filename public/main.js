// wonnyoi.com — 언어 전환, 프로젝트 카드 그리기, 입대일 표시, 스크롤 페이드인.
// HTML 문자열을 쓰지 않고 요소를 하나씩 만들어 넣습니다(innerHTML 금지).

import { projects } from './projects.js?v=20261130b';

const root = document.documentElement;

// 다른 사이트가 이 페이지를 프레임 안에 넣었으면 아무것도 보여 주지 않고 멈춥니다.
// (응답 헤더가 먼저 막지만, 헤더가 빠졌을 때를 대비한 두 번째 방어선입니다.)
if (window.top !== window.self) {
  root.classList.add('is-framed');
  throw new Error('다른 사이트 안(iframe)에서는 표시하지 않아요');
}

root.classList.add('js');

/* ---------- 작은 도구 ---------- */

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = text;
  return node;
}

// { ko, en } 이면 두 언어를 모두 넣고(CSS가 하나만 보여 줌), 글자면 그대로 넣습니다.
function plain(value) {
  return typeof value === 'string' || typeof value === 'number' ? String(value) : '';
}

function fillText(node, value) {
  if (value && typeof value === 'object') {
    const ko = el('span', 't-ko', plain(value.ko));
    const en = el('span', 't-en', plain(value.en));
    en.lang = 'en';
    node.append(ko, en);
  } else {
    node.textContent = plain(value);
  }
  return node;
}

function safeHttpsUrl(url) {
  try {
    const parsed = new URL(String(url));
    return parsed.protocol === 'https:' ? parsed.href : null;
  } catch {
    return null;
  }
}

/* ---------- 언어 전환 ---------- */

const LANGS = ['ko', 'en'];
const TITLES = { ko: '신원영 — wonnyoi', en: 'Shin Wonyoung — wonnyoi' };
const TOGGLE_LABELS = { ko: 'Switch to English', en: '한국어로 보기' };
const langButton = document.querySelector('[data-js="lang-toggle"]');

function readSavedLang() {
  try {
    const saved = window.localStorage.getItem('lang');
    return LANGS.includes(saved) ? saved : 'ko';
  } catch {
    return 'ko';
  }
}

function setLang(lang, { save = true } = {}) {
  root.dataset.lang = lang;
  root.lang = lang;
  document.title = TITLES[lang];
  if (langButton) langButton.setAttribute('aria-label', TOGGLE_LABELS[lang]);
  if (!save) return;
  try {
    window.localStorage.setItem('lang', lang);
  } catch {
    // 저장이 막힌 브라우저에서는 이번 방문 동안만 적용됩니다.
  }
}

setLang(readSavedLang(), { save: false });

if (langButton) {
  langButton.addEventListener('click', () => {
    setLang(root.dataset.lang === 'en' ? 'ko' : 'en');
  });
}

/* ---------- 이메일 링크 ---------- */

// HTML에는 주소가 나뉘어 적혀 있고, 여기서 합쳐서 누를 수 있는 메일 링크로 만듭니다.
const emailLink = document.querySelector('[data-js="email"]');
if (emailLink) {
  const user = emailLink.dataset.user ?? '';
  const host = emailLink.dataset.host ?? '';
  if (/^[a-z0-9._-]+$/i.test(user) && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(host)) {
    const address = `${user}@${host}`;
    emailLink.href = `mailto:${address}`;
    const text = emailLink.querySelector('[data-js="email-text"]');
    if (text) text.textContent = address;
  }
}

/* ---------- 프로젝트 카드 ---------- */

function renderProject(project) {
  const card = el('article', 'card reveal');

  const head = el('div', 'card__head');
  head.append(fillText(el('h3', 'card__name'), project.name));
  if (project.status) head.append(fillText(el('span', 'card__status'), project.status));
  card.append(head);

  if (project.summary) card.append(fillText(el('p', 'card__summary'), project.summary));

  if (Array.isArray(project.points) && project.points.length > 0) {
    const list = el('ul', 'card__points');
    for (const point of project.points) list.append(fillText(el('li'), point));
    card.append(list);
  }

  if (project.art) {
    const art = el('pre', 'card__art', plain(project.art));
    art.setAttribute('aria-hidden', 'true');
    card.append(art);
  }

  if (Array.isArray(project.tags) && project.tags.length > 0) {
    const tags = el('ul', 'tags');
    for (const tag of project.tags) tags.append(fillText(el('li', 'tag'), tag));
    card.append(tags);
  }

  const links = el('div', 'card__links');
  for (const link of Array.isArray(project.links) ? project.links : []) {
    const href = link && typeof link === 'object' ? safeHttpsUrl(link.url) : null;
    if (!href) continue;
    const anchor = el('a', 'card__link');
    anchor.href = href;
    anchor.rel = 'noopener noreferrer';
    fillText(anchor, link.label);
    const arrow = el('span', 'card__arrow', ' ↗');
    arrow.setAttribute('aria-hidden', 'true');
    anchor.append(arrow);
    links.append(anchor);
  }
  if (links.childElementCount > 0) card.append(links);

  return card;
}

const projectRoot = document.querySelector('[data-js="projects"]');
if (projectRoot && Array.isArray(projects)) {
  const valid = projects.filter((project) => project && typeof project === 'object');
  projectRoot.append(...valid.map(renderProject));
}

/* ---------- 입대일 표시 (한국 시간 기준) ---------- */

const DAY_MS = 24 * 60 * 60 * 1000;
const KST_OFFSET_MS = 9 * 60 * 60 * 1000;
const ENLIST_DAY = Math.floor(Date.UTC(2026, 11, 21) / DAY_MS); // 2026-12-21

function serviceChipText(now = Date.now()) {
  const today = Math.floor((now + KST_OFFSET_MS) / DAY_MS);
  const daysLeft = ENLIST_DAY - today;
  if (daysLeft > 0) return `D-${daysLeft}`;
  if (daysLeft === 0) return 'D-DAY';
  const dayOfService = 1 - daysLeft;
  return { ko: `복무 ${dayOfService}일째`, en: `Day ${dayOfService} of service` };
}

const chip = document.querySelector('[data-js="service-chip"]');
if (chip) {
  fillText(chip, serviceChipText());
  chip.hidden = false;
}

/* ---------- 스크롤 페이드인 ---------- */

const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

if (!reduceMotion && 'IntersectionObserver' in window) {
  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        entry.target.classList.add('is-visible');
        observer.unobserve(entry.target);
      }
    },
    { rootMargin: '0px 0px -8% 0px' },
  );

  // 처음부터 화면에 보이는 것은 그대로 두고, 아래에 있는 것만 숨겼다가 보여 줍니다.
  for (const node of document.querySelectorAll('.reveal')) {
    if (node.getBoundingClientRect().top < window.innerHeight * 0.92) continue;
    node.classList.add('is-hidden');
    observer.observe(node);
  }
}
