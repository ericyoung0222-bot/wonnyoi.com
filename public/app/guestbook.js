// 방명록: 누구나 읽고, 로그인한 사람만 씁니다. 내 글은 수정·삭제할 수 있습니다.
import { $, api, bindCounter, clampBody, confirmClick, el, errorText, fill, formatTime, mountTurnstile, renderAccountLink, showStatus, t } from './common.js';

const MAX = 300;
const list = $('list');
const more = $('more');
const listStatus = $('list-status');
const form = $('form');
const input = $('body');
const formStatus = $('form-status');
const submit = $('submit');
const loginHint = $('login-hint');

let cursor = null;
let turnstile = { token: () => null, reset: () => {} };

function renderItem(item) {
  const node = el('li', 'entry');
  const head = el('div', 'entry__head');
  // 닉네임은 <bdi>에 넣습니다. 오른쪽에서 왼쪽으로 쓰는 글자(아랍·히브리)가 옆의 표식 글자 순서를 뒤섞지 못하게 합니다.
  head.append(el('bdi', 'entry__name', item.nickname));
  // 닉네임은 누구나 같은 이름으로 정할 수 있어서, 계정마다 고정된 표식을 따로 붙입니다.
  // 주인 배지는 서버가 주인 계정이라고 알려 준 글에만 붙습니다(닉네임으로는 흉내 낼 수 없음).
  if (item.owner) head.append(fill(el('span', 'entry__owner'), t('주인', 'Owner')));
  if (item.mark) head.append(el('span', 'entry__mark', `#${item.mark}`));
  const time = el('time', 'entry__time', formatTime(item.createdAt));
  time.dateTime = new Date(item.createdAt * 1000).toISOString();
  head.append(time);
  if (item.edited) head.append(fill(el('span', 'entry__edited'), t('수정됨', 'edited')));
  // 글 내용은 글자로만 넣습니다. 태그가 들어 있어도 그대로 글자로 보입니다.
  const body = el('p', 'entry__body', item.body);
  node.append(head, body);

  if (item.mine) {
    const tools = el('div', 'entry__tools');
    const edit = fill(el('button', 'btn btn--quiet'), t('수정', 'Edit'));
    const remove = fill(el('button', 'btn btn--quiet'), t('삭제', 'Delete'));
    edit.type = 'button';
    remove.type = 'button';
    tools.append(edit, remove);
    node.append(tools);

    edit.addEventListener('click', () => startEdit(node, item, body, tools));
    // 한 번 누른 뒤 2초가 지나 다시 눌러야 지워집니다(더블클릭으로는 지워지지 않음).
    confirmClick(remove, t('정말 삭제', 'Confirm delete'), async () => {
      try {
        await api('DELETE', `/api/guestbook/${item.id}`);
        node.remove();
      } catch (error) {
        showStatus(listStatus, errorText(error), 'error');
      }
    });
  }
  return node;
}

function startEdit(node, item, body, tools) {
  const area = el('textarea', 'field__input');
  area.rows = 4;
  area.maxLength = MAX * 2;
  area.autocomplete = 'off';
  area.value = item.body;
  const counter = el('span', 'field__count');
  const save = fill(el('button', 'btn'), t('저장', 'Save'));
  const cancel = fill(el('button', 'btn btn--quiet'), t('취소', 'Cancel'));
  save.type = 'button';
  cancel.type = 'button';
  const row = el('div', 'entry__tools');
  row.append(save, cancel, counter);
  if (body.nextElementSibling?.classList.contains('entry__more')) body.nextElementSibling.remove();
  body.hidden = true;
  tools.hidden = true;
  node.append(area, row);
  bindCounter(area, counter, MAX);
  area.focus();

  const close = () => {
    area.remove();
    row.remove();
    body.hidden = false;
    tools.hidden = false;
  };
  cancel.addEventListener('click', close);
  save.addEventListener('click', async () => {
    save.disabled = true;
    try {
      await api('PATCH', `/api/guestbook/${item.id}`, { body: area.value });
      item.body = area.value.trim();
      body.textContent = item.body;
      close();
      clampBody(body);
    } catch (error) {
      save.disabled = false;
      showStatus(listStatus, errorText(error), 'error');
    }
  });
}

async function loadPage(reset = false) {
  more.disabled = true;
  try {
    const data = await api('GET', `/api/guestbook${cursor && !reset ? `?cursor=${encodeURIComponent(cursor)}` : ''}`);
    if (reset) list.replaceChildren();
    const nodes = data.items.map(renderItem);
    list.append(...nodes);
    for (const node of nodes) clampBody(node.querySelector('.entry__body'));
    cursor = data.nextCursor;
    more.hidden = cursor === null;
    if (list.childElementCount === 0) showStatus(listStatus, t('아직 글이 없어요. 첫 글을 남겨 주세요.', 'No entries yet. Be the first to write.'), 'info');
    else showStatus(listStatus, null);
  } catch (error) {
    showStatus(listStatus, errorText(error), 'error');
  } finally {
    more.disabled = false;
  }
}

more.addEventListener('click', () => loadPage(false));

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  const text = input.value.trim();
  if ([...text].length < 1 || [...text].length > MAX) {
    showStatus(formStatus, t(`1자 이상 ${MAX}자 이하로 써 주세요.`, `Write between 1 and ${MAX} characters.`), 'error');
    return;
  }
  const token = turnstile.token();
  if (!token) {
    showStatus(formStatus, t('아래의 자동 입력 방지 확인이 끝나면 다시 눌러 주세요.', 'Wait for the bot check below to finish, then try again.'), 'error');
    return;
  }
  submit.disabled = true;
  try {
    await api('POST', '/api/guestbook', { body: text, turnstile: token });
    input.value = '';
    input.dispatchEvent(new Event('input'));
    showStatus(formStatus, t('글을 남겼어요.', 'Your entry was posted.'), 'ok');
    cursor = null;
    await loadPage(true);
  } catch (error) {
    showStatus(formStatus, errorText(error), 'error');
  } finally {
    turnstile.reset();
    submit.disabled = false;
  }
});

const user = await renderAccountLink();
// 목록을 먼저 불러옵니다. 자동 입력 방지 위젯(외부 스크립트)이 늦거나 막혀도 글은 바로 보여야 합니다.
const listed = loadPage(true);
if (user) {
  form.hidden = false;
  bindCounter(input, $('count'), MAX);
  mountTurnstile($('turnstile')).then((mounted) => {
    turnstile = mounted;
  });
} else {
  loginHint.hidden = false;
}
await listed;
