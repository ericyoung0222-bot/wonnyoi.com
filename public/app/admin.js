// 관리자 화면: 받은 편지 읽기, 방명록 숨김·삭제, 전체 편지 PDF로 내보내기, 주인 계정 표시.
// 이 파일 자체에는 비밀이 없습니다. 모든 자료는 Cloudflare Access 토큰을 검증하는 /api/admin 에서만 나옵니다.
import { $, api, clampBody, confirmClick, el, errorText, formatDate, formatTime, showStatus } from './common.js';

// X-Requested-With: Access 세션이 끝났을 때 로그인 화면으로 넘기지 않고 401을 받기 위한 헤더입니다.
const ADMIN_HEADERS = { 'X-Requested-With': 'XMLHttpRequest', 'X-Admin-Request': '1' };
const admin = (method, path, body) => api(method, `/api/admin/${path}`, body, ADMIN_HEADERS);

const status = $('status');
const letterList = $('letter-list');
const lettersMore = $('letters-more');
const reader = $('reader');
const guestbookList = $('guestbook-list');
const guestbookMore = $('guestbook-more');
const sections = { letters: $('letters'), guestbook: $('guestbook') };

function fail(error) {
  const expired = error.status === 401 || error.status === 0;
  showStatus(status, expired ? '로그인 시간이 끝났어요. 페이지를 새로 고쳐 다시 로그인해 주세요.' : errorText(error).ko, 'error');
}

function button(label, className = 'btn btn--quiet') {
  const node = el('button', className, label);
  node.type = 'button';
  return node;
}

// 보낸 사람 한 줄. 이름과 표식을 서로 다른 요소에 넣어, 닉네임 안에 '#표식'처럼 보이는 글자를 넣어도 구분됩니다.
//  - name: 편지는 보낼 때의 닉네임, 방명록은 지금 닉네임
//  - mark: 계정마다 고정된 표식. 같은 닉네임을 쓰는 다른 사람을 구분합니다.
//  - 이름은 <bdi>에 넣습니다. 아랍·히브리 글자로 된 닉네임이 옆의 표식 글자 순서를 뒤섞지 못하게 합니다.
function senderLine(name, mark, nowName, when) {
  const line = el('p', 'entry__time');
  line.append(el('bdi', 'entry__sender', name), el('span', 'entry__mark', ` #${mark}`));
  if (nowName && nowName !== name) line.append(el('span', '', ' (지금 닉네임: '), el('bdi', '', nowName), el('span', '', ')'));
  line.append(el('span', '', ` · ${when}`));
  return line;
}

/* ---------- 받은 편지 ---------- */

function letterArticle(letter) {
  const fragment = document.createDocumentFragment();
  fragment.append(el('h2', 'card__name', letter.title));
  fragment.append(senderLine(letter.senderName, letter.sender, letter.nickname, formatTime(letter.createdAt)));
  // 편지 내용은 글자로만 넣습니다. 풀 수 없는 편지는 그 사실만 적습니다.
  if (letter.body === null) fragment.append(el('p', 'entry__note', errorText({ code: 'unreadable' }).ko));
  else fragment.append(el('p', 'letter__body', letter.body));
  return fragment;
}

async function openLetter(item, row) {
  try {
    const letter = await admin('GET', `letters/${item.id}`);
    reader.replaceChildren(letterArticle(letter));
    reader.hidden = false;
    reader.scrollIntoView({ block: 'nearest' });
    if (!item.readAt) {
      await admin('POST', `letters/${item.id}/read`, {});
      item.readAt = 1;
      row.classList.remove('is-unread');
    }
    showStatus(status, null);
  } catch (error) {
    fail(error);
  }
}

function letterRow(item) {
  const row = el('li', `entry${item.readAt || item.sealed ? '' : ' is-unread'}`);
  const head = el('div', 'entry__head');
  head.append(el('span', 'entry__name', item.title));
  row.append(head, senderLine(item.senderName, item.sender, item.nickname, formatDate(item.createdAt)));
  if (item.sealed) {
    row.append(el('p', 'entry__note', `봉인됨 · ${formatDate(item.openAt)}에 열려요`));
  } else {
    const open = button(item.readAt ? '다시 읽기' : '읽기');
    open.addEventListener('click', () => openLetter(item, row));
    const tools = el('div', 'entry__tools');
    tools.append(open);
    row.append(tools);
  }
  return row;
}

// 목록은 50개씩 받고, "더 보기"로 끝까지 이어 볼 수 있습니다.
let letterCursor = null;

async function loadLetters(reset) {
  lettersMore.disabled = true;
  try {
    const data = await admin('GET', `letters${letterCursor && !reset ? `?cursor=${encodeURIComponent(letterCursor)}` : ''}`);
    if (reset) letterList.replaceChildren();
    letterList.append(...data.items.map(letterRow));
    letterCursor = data.nextCursor;
    lettersMore.hidden = letterCursor === null;
    showStatus(status, letterList.childElementCount === 0 ? '아직 받은 편지가 없어요.' : null);
  } catch (error) {
    fail(error);
  } finally {
    lettersMore.disabled = false;
  }
}

/* ---------- 방명록 관리 ---------- */

function guestbookRow(item) {
  const row = el('li', `entry${item.hiddenAt ? ' is-hidden-entry' : ''}`);
  const head = el('div', 'entry__head');
  head.append(el('bdi', 'entry__name', item.nickname), el('span', 'entry__mark', `#${item.sender}`), el('span', 'entry__time', formatTime(item.createdAt)));
  if (item.hiddenAt) head.append(el('span', 'entry__edited', '숨김'));
  const tools = el('div', 'entry__tools');
  const hide = button(item.hiddenAt ? '다시 보이기' : '숨기기');
  const remove = button('삭제');
  tools.append(hide, remove);
  // 버튼을 글보다 위에 둡니다(아주 긴 글 아래로 버튼이 밀려나지 않게).
  row.append(head, tools, el('p', 'entry__body', item.body));

  hide.addEventListener('click', async () => {
    try {
      await admin('POST', `guestbook/${item.id}/hide`, { hidden: !item.hiddenAt });
      await loadGuestbook(true);
    } catch (error) {
      fail(error);
    }
  });
  // 한 번 누른 뒤 2초가 지나 다시 눌러야 지워집니다(더블클릭으로는 지워지지 않음).
  confirmClick(remove, '정말 삭제', async () => {
    try {
      await admin('DELETE', `guestbook/${item.id}`);
      row.remove();
    } catch (error) {
      fail(error);
    }
  });
  return row;
}

let guestbookCursor = null;

async function loadGuestbook(reset) {
  guestbookMore.disabled = true;
  try {
    const data = await admin('GET', `guestbook${guestbookCursor && !reset ? `?cursor=${encodeURIComponent(guestbookCursor)}` : ''}`);
    if (reset) guestbookList.replaceChildren();
    const rows = data.items.map(guestbookRow);
    guestbookList.append(...rows);
    for (const row of rows) clampBody(row.querySelector('.entry__body'));
    guestbookCursor = data.nextCursor;
    guestbookMore.hidden = guestbookCursor === null;
  } catch (error) {
    fail(error);
  } finally {
    guestbookMore.disabled = false;
  }
}

/* ---------- 주인 계정 ---------- */

const ownerNow = $('owner-now');
const ownerHere = $('owner-here');

function showOwner(owner) {
  if (!owner) {
    ownerNow.textContent = '아직 주인으로 표시된 계정이 없어요.';
    return;
  }
  ownerNow.replaceChildren(el('span', '', '지금 주인으로 표시된 계정: '), el('bdi', 'entry__sender', owner.nickname));
  if (owner.mark) ownerNow.append(el('span', 'entry__mark', ` #${owner.mark}`));
}

async function loadOwner() {
  try {
    showOwner((await admin('GET', 'owner')).owner);
  } catch (error) {
    fail(error);
  }
}

// 버튼을 누르면 어느 계정이 주인이 되는지 미리 보여 줍니다(다른 계정으로 로그인된 줄 모르고 누르는 실수 방지).
async function loadHere() {
  try {
    const me = await api('GET', '/api/me');
    if (me.user) ownerHere.replaceChildren(el('span', '', '이 브라우저에 로그인된 방명록 계정: '), el('bdi', 'entry__sender', me.user.nickname));
    else ownerHere.textContent = '이 브라우저는 방명록에 로그인돼 있지 않아요. 먼저 로그인해 주세요.';
  } catch (error) {
    fail(error);
  }
}

// 한 번 누른 뒤 2초가 지나 다시 눌러야 실행됩니다.
confirmClick($('owner-set'), '정말 이 계정을 주인으로 표시', async () => {
  try {
    await admin('POST', 'owner', {});
    await loadOwner();
    showStatus(status, '이 브라우저에 로그인된 계정을 주인으로 표시했어요. 방명록의 내 글에 주인 배지가 붙어요.', 'ok');
  } catch (error) {
    fail(error);
  }
});

/* ---------- 화면 전환·내보내기 ---------- */

function show(name) {
  for (const [key, node] of Object.entries(sections)) node.hidden = key !== name;
  $('tab-letters').classList.toggle('btn--quiet', name !== 'letters');
  $('tab-guestbook').classList.toggle('btn--quiet', name !== 'guestbook');
}

$('tab-letters').addEventListener('click', () => {
  show('letters');
  loadLetters(true);
});
$('tab-guestbook').addEventListener('click', () => {
  show('guestbook');
  loadGuestbook(true);
});
lettersMore.addEventListener('click', () => loadLetters(false));
guestbookMore.addEventListener('click', () => loadGuestbook(false));

// 개봉된 편지를 인쇄용 화면에 모두 펼친 뒤 브라우저의 인쇄 창을 엽니다("PDF로 저장" 선택).
$('export').addEventListener('click', async () => {
  try {
    // 서버가 40통씩 나눠 주므로, 다음 묶음이 없을 때까지 이어서 받습니다.
    const letters = [];
    let cursor = null;
    do {
      const data = await admin('GET', `letters/export${cursor ? `?cursor=${encodeURIComponent(cursor)}` : ''}`);
      letters.push(...data.items);
      cursor = data.nextCursor;
    } while (cursor);
    const print = $('print');
    print.replaceChildren(
      el('h1', 'app__title', '받은 편지'),
      ...letters.map((letter) => {
        const article = el('article', 'letter letter--print');
        article.append(letterArticle(letter));
        return article;
      }),
    );
    if (letters.length === 0) {
      showStatus(status, '내보낼 편지가 없어요.', 'info');
      return;
    }
    const broken = letters.filter((letter) => letter.body === null).length;
    showStatus(status, broken > 0 ? `풀 수 없는 편지 ${broken}통은 제목만 들어갔어요.` : null, 'error');
    window.print();
  } catch (error) {
    fail(error);
  }
});

await loadLetters(true);
await loadOwner();
await loadHere();
