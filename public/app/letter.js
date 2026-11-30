// 편지 쓰기: 로그인한 사람만 보낼 수 있고, 보낸 뒤에는 목록(제목·보낸 날·개봉일)만 보입니다.
import { $, api, bindCounter, el, errorText, fill, formatDate, mountTurnstile, renderAccountLink, showStatus, t } from './common.js';

const BODY_MAX = 2000;
const TITLE_MAX = 60;
const form = $('form');
const title = $('title');
const body = $('body');
const openAt = $('open-at');
const submit = $('submit');
const formStatus = $('form-status');
const sent = $('sent');
const sentStatus = $('sent-status');

let turnstile = { token: () => null, reset: () => {} };

// 개봉일은 한국 날짜 기준 내일부터 고를 수 있습니다.
function tomorrowInSeoul() {
  return new Date(Date.now() + 9 * 3600e3 + 86400e3).toISOString().slice(0, 10);
}

async function loadSent() {
  try {
    const data = await api('GET', '/api/letters/mine');
    sent.replaceChildren(
      ...data.items.map((item) => {
        const node = el('li', 'entry');
        const head = el('div', 'entry__head');
        head.append(el('span', 'entry__name', item.title), el('span', 'entry__time', formatDate(item.createdAt)));
        node.append(head);
        const note =
          item.openAt === null
            ? t('바로 읽을 수 있는 편지', 'Can be read right away')
            : t(`${formatDate(item.openAt)}에 열리는 편지`, `Sealed until ${formatDate(item.openAt)}`);
        node.append(fill(el('p', 'entry__note'), note));
        return node;
      }),
    );
    showStatus(sentStatus, data.items.length === 0 ? t('아직 보낸 편지가 없어요.', 'You have not sent a letter yet.') : null);
  } catch (error) {
    showStatus(sentStatus, errorText(error), 'error');
  }
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  const titleText = title.value.trim();
  const bodyText = body.value.trim();
  if ([...titleText].length < 1 || [...titleText].length > TITLE_MAX || [...bodyText].length < 1 || [...bodyText].length > BODY_MAX) {
    showStatus(formStatus, t(`제목은 ${TITLE_MAX}자, 내용은 ${BODY_MAX}자까지 쓸 수 있어요.`, `Title up to ${TITLE_MAX} characters, letter up to ${BODY_MAX}.`), 'error');
    return;
  }
  const token = turnstile.token();
  if (!token) {
    showStatus(formStatus, t('아래의 자동 입력 방지 확인이 끝나면 다시 눌러 주세요.', 'Wait for the bot check below to finish, then try again.'), 'error');
    return;
  }
  submit.disabled = true;
  try {
    await api('POST', '/api/letters', { title: titleText, body: bodyText, openAt: openAt.value || null, turnstile: token });
    form.reset();
    title.dispatchEvent(new Event('input'));
    body.dispatchEvent(new Event('input'));
    showStatus(formStatus, t('편지를 보냈어요. 원영만 읽을 수 있어요.', 'Your letter was sent. Only Wonyoung can read it.'), 'ok');
    await loadSent();
  } catch (error) {
    showStatus(formStatus, errorText(error), 'error');
  } finally {
    turnstile.reset();
    submit.disabled = false;
  }
});

const user = await renderAccountLink();
if (user) {
  $('writer').hidden = false;
  openAt.min = tomorrowInSeoul();
  bindCounter(title, $('title-count'), TITLE_MAX);
  bindCounter(body, $('body-count'), BODY_MAX);
  // 목록을 먼저 불러옵니다. 자동 입력 방지 위젯(외부 스크립트)이 늦거나 막혀도 목록은 바로 보여야 합니다.
  mountTurnstile($('turnstile')).then((mounted) => {
    turnstile = mounted;
  });
  await loadSent();
} else {
  $('login-hint').hidden = false;
}
