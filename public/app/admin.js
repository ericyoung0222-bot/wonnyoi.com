// 관리자 화면: 받은 편지 읽기, 방명록 숨김·삭제, 전체 편지 PDF로 내보내기.
// 이 파일 자체에는 비밀이 없습니다. 모든 자료는 Cloudflare Access 토큰을 검증하는 /api/admin 에서만 나옵니다.
import { $, api, el, errorText, formatDate, formatTime, showStatus } from './common.js';

// X-Requested-With: Access 세션이 끝났을 때 로그인 화면으로 넘기지 않고 401을 받기 위한 헤더입니다.
const ADMIN_HEADERS = { 'X-Requested-With': 'XMLHttpRequest', 'X-Admin-Request': '1' };
const admin = (method, path, body) => api(method, `/api/admin/${path}`, body, ADMIN_HEADERS);

const status = $('status');
const letterList = $('letter-list');
const reader = $('reader');
const guestbookList = $('guestbook-list');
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

/* ---------- 받은 편지 ---------- */

function letterArticle(letter) {
  const fragment = document.createDocumentFragment();
  fragment.append(el('h2', 'card__name', letter.title));
  // #뒤의 표식은 계정마다 고정이라, 같은 닉네임을 쓰는 다른 사람을 구분할 수 있습니다.
  fragment.append(el('p', 'entry__time', `${letter.nickname} #${letter.sender} · ${formatTime(letter.createdAt)}`));
  // 편지 내용은 글자로만 넣습니다.
  fragment.append(el('p', 'letter__body', letter.body));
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

async function loadLetters() {
  try {
    const data = await admin('GET', 'letters');
    letterList.replaceChildren(
      ...data.items.map((item) => {
        const row = el('li', `entry${item.readAt || item.sealed ? '' : ' is-unread'}`);
        const head = el('div', 'entry__head');
        head.append(el('span', 'entry__name', item.title), el('span', 'entry__time', `${item.nickname} #${item.sender} · ${formatDate(item.createdAt)}`));
        row.append(head);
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
      }),
    );
    showStatus(status, data.items.length === 0 ? '아직 받은 편지가 없어요.' : null);
  } catch (error) {
    fail(error);
  }
}

/* ---------- 방명록 관리 ---------- */

async function loadGuestbook() {
  try {
    const data = await admin('GET', 'guestbook');
    guestbookList.replaceChildren(
      ...data.items.map((item) => {
        const row = el('li', `entry${item.hiddenAt ? ' is-hidden-entry' : ''}`);
        const head = el('div', 'entry__head');
        head.append(el('span', 'entry__name', item.nickname), el('span', 'entry__time', `#${item.sender} · ${formatTime(item.createdAt)}`));
        if (item.hiddenAt) head.append(el('span', 'entry__edited', '숨김'));
        const tools = el('div', 'entry__tools');
        const hide = button(item.hiddenAt ? '다시 보이기' : '숨기기');
        const remove = button('삭제');
        tools.append(hide, remove);
        row.append(head, el('p', 'entry__body', item.body), tools);

        hide.addEventListener('click', async () => {
          try {
            await admin('POST', `guestbook/${item.id}/hide`, { hidden: !item.hiddenAt });
            await loadGuestbook();
          } catch (error) {
            fail(error);
          }
        });
        remove.addEventListener('click', async () => {
          if (remove.dataset.armed !== '1') {
            remove.dataset.armed = '1';
            remove.textContent = '정말 삭제';
            return;
          }
          try {
            await admin('DELETE', `guestbook/${item.id}`);
            row.remove();
          } catch (error) {
            fail(error);
          }
        });
        return row;
      }),
    );
  } catch (error) {
    fail(error);
  }
}

/* ---------- 화면 전환·내보내기 ---------- */

function show(name) {
  for (const [key, node] of Object.entries(sections)) node.hidden = key !== name;
  $('tab-letters').classList.toggle('btn--quiet', name !== 'letters');
  $('tab-guestbook').classList.toggle('btn--quiet', name !== 'guestbook');
}

$('tab-letters').addEventListener('click', () => {
  show('letters');
  loadLetters();
});
$('tab-guestbook').addEventListener('click', () => {
  show('guestbook');
  loadGuestbook();
});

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
    window.print();
  } catch (error) {
    fail(error);
  }
});

await loadLetters();
