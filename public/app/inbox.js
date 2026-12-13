// 받은 편지함: 주인으로 표시된 계정으로 방금(1시간 안에) 로그인했을 때만 편지가 보입니다.
// 이 파일과 화면 자체에는 편지가 없습니다. 편지는 /api/inbox 가 요청마다 주인 계정인지 확인하고 내줍니다.
import { $, api, el, errorText, fill, formatDate, letterArticle, lookup, renderAccountLink, senderLine, showStatus, t } from './common.js';

const PROVIDER_NAMES = { kakao: t('카카오', 'Kakao'), google: t('구글', 'Google') };

const status = $('status');
const panel = $('panel');
const list = $('list');
const more = $('more');
const reader = $('reader');
const relogin = $('relogin');

let me = null;
let cursor = null;
// 이 로그인으로 편지함이 열려 있는 마지막 시각(밀리초). 서버가 알려 준 남은 시간으로 정합니다.
let freshUntil = 0;
let freshTimer = 0;

// 편지가 화면에 남지 않게 비웁니다(다시 로그인해야 하거나 권한이 없어졌을 때).
function clearLetters() {
  freshUntil = 0;
  clearTimeout(freshTimer);
  panel.hidden = true;
  reader.hidden = true;
  reader.replaceChildren();
  list.replaceChildren();
}

// 다시 로그인하는 버튼: 이 계정에 연결된 로그인 방식만 보여 주고, 끝나면 이 화면으로 돌아옵니다.
async function askRelogin() {
  clearLetters();
  showStatus(status, null);
  let enabled = [];
  try {
    enabled = (await api('GET', '/api/config')).providers;
  } catch {
    enabled = [];
  }
  const mine = (me?.providers ?? []).filter((name) => enabled.includes(name) && lookup(PROVIDER_NAMES, name));
  if (mine.length === 0) {
    // 로그인을 꺼 두었거나 로그인 방식을 불러오지 못한 경우: 누를 버튼이 없으므로 다른 길을 알려 줍니다.
    relogin.hidden = true;
    return showStatus(status, t('로그인한 지 1시간이 지났는데 지금은 다시 로그인할 수 없어요. 편지는 관리자 화면(/admin)에서 볼 수 있어요.', 'It has been over an hour since you signed in, and signing in again is not available right now. Letters can be read on the admin page (/admin).'), 'info');
  }
  $('relogin-buttons').replaceChildren(
    ...mine.map((name) => {
      const label = lookup(PROVIDER_NAMES, name);
      const link = el('a', `btn btn--wide btn--${name}`);
      link.href = `/api/auth/${name}/start?next=/inbox`;
      return fill(link, t(`${label.ko}로 다시 로그인`, `Sign in again with ${label.en}`));
    }),
  );
  relogin.hidden = false;
}

function fail(error) {
  if (error.code === 'inbox_relogin') return askRelogin();
  if (error.status === 401) {
    clearLetters();
    $('login-hint').hidden = false;
    return showStatus(status, errorText(error), 'error');
  }
  if (error.status === 403) {
    clearLetters();
    return showStatus(status, t('이 화면은 사이트 주인만 볼 수 있어요.', 'Only the site owner can see this page.'), 'error');
  }
  if (error.status === 404 && list.childElementCount === 0) {
    clearLetters();
    return showStatus(status, t('지금은 이 화면을 꺼 두었어요. 편지는 관리자 화면(/admin)에서 볼 수 있어요.', 'This page is turned off for now. Letters can be read on the admin page (/admin).'), 'info');
  }
  return showStatus(status, errorText(error), 'error');
}

function button(label) {
  const node = fill(el('button', 'btn btn--quiet'), label);
  node.type = 'button';
  return node;
}

async function openLetter(item, row, open) {
  try {
    const letter = await api('GET', `/api/inbox/${item.id}`);
    reader.replaceChildren(letterArticle(letter));
    reader.hidden = false;
    reader.scrollIntoView({ block: 'nearest' });
    showStatus(status, null);
    if (!item.readAt) await markRead(item, row, open);
  } catch (error) {
    fail(error);
  }
}

// 읽음 표시만 실패한 경우(다른 탭에서 다시 로그인해 이 탭의 확인 값이 옛것이 된 경우 등)에는
// 방금 연 편지를 지우지 않고 안내만 합니다. 편지는 읽지 않음으로 남습니다.
async function markRead(item, row, open) {
  try {
    await api('POST', `/api/inbox/${item.id}/read`, {});
  } catch (error) {
    if (error.code === 'inbox_relogin' || error.status === 401) throw error;
    showStatus(status, errorText(error), 'error');
    return;
  }
  item.readAt = 1;
  row.classList.remove('is-unread');
  fill(open, t('다시 읽기', 'Read again'));
}

// 1시간이 지나면 누르지 않아도 화면의 편지를 비웁니다. 타이머는 탭이 뒤에 있거나 컴퓨터가 잠들면 늦어질 수 있어서,
// 화면으로 돌아올 때도 한 번 더 확인합니다.
function expireIfStale() {
  if (freshUntil !== 0 && Date.now() >= freshUntil) askRelogin();
}
function watchFresh(seconds) {
  if (typeof seconds !== 'number') return;
  freshUntil = Date.now() + seconds * 1000;
  clearTimeout(freshTimer);
  freshTimer = setTimeout(expireIfStale, seconds * 1000 + 500);
}
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) expireIfStale();
});

function letterRow(item) {
  const row = el('li', `entry${item.readAt || item.sealed ? '' : ' is-unread'}`);
  const head = el('div', 'entry__head');
  head.append(el('span', 'entry__name', item.title));
  row.append(head, senderLine(item.senderName, item.sender, item.nickname, formatDate(item.createdAt)));
  if (item.sealed) {
    row.append(fill(el('p', 'entry__note'), t(`봉인됨 · ${formatDate(item.openAt)}에 열려요`, `Sealed · opens on ${formatDate(item.openAt)}`)));
  } else {
    const open = button(item.readAt ? t('다시 읽기', 'Read again') : t('읽기', 'Read'));
    open.addEventListener('click', () => openLetter(item, row, open));
    const tools = el('div', 'entry__tools');
    tools.append(open);
    row.append(tools);
  }
  return row;
}

// 목록은 50개씩 받고, "더 보기"로 끝까지 이어 볼 수 있습니다.
async function loadLetters(reset) {
  more.disabled = true;
  try {
    const data = await api('GET', `/api/inbox${cursor && !reset ? `?cursor=${encodeURIComponent(cursor)}` : ''}`);
    if (reset) list.replaceChildren();
    list.append(...data.items.map(letterRow));
    cursor = data.nextCursor;
    more.hidden = cursor === null;
    panel.hidden = false;
    watchFresh(data.freshFor);
    showStatus(status, list.childElementCount === 0 ? t('아직 받은 편지가 없어요.', 'No letters yet.') : null);
  } catch (error) {
    fail(error);
  } finally {
    more.disabled = false;
  }
}

more.addEventListener('click', () => loadLetters(false));

me = await renderAccountLink();
if (!me) {
  $('login-hint').hidden = false;
} else if (me.owner !== true) {
  showStatus(status, t('이 화면은 사이트 주인만 볼 수 있어요.', 'Only the site owner can see this page.'), 'info');
} else {
  await loadLetters(true);
}
