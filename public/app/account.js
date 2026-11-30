// 로그인 화면과 계정 화면(닉네임 수정, 로그인 방식 연결·해제, 로그아웃, 계정 삭제).
import { $, api, confirmClick, el, errorText, fill, formatDate, loadMe, lookup, showStatus, t } from './common.js';
import { LOGIN_ERRORS } from './messages.js';

const PROVIDER_NAMES = { kakao: t('카카오', 'Kakao'), google: t('구글', 'Google') };
const providerName = (name) => lookup(PROVIDER_NAMES, name) ?? t(String(name), String(name));
const page = document.body.dataset.page;
const params = new URLSearchParams(window.location.search);

// 로그인 뒤 돌아갈 곳은 이 사이트 안의 경로만 넘깁니다(서버도 한 번 더 확인합니다).
function nextPath() {
  const value = params.get('next') || '/';
  return /^\/[A-Za-z0-9\-._~/]*$/.test(value) && !value.startsWith('//') ? value : '/';
}

async function providerButtons(container, makeHref, label) {
  const config = await api('GET', '/api/config');
  const buttons = config.providers.map((name) => {
    const link = el('a', `btn btn--wide btn--${name}`);
    link.href = makeHref(name);
    fill(link, label(providerName(name)));
    return link;
  });
  container.replaceChildren(...buttons);
  return config.providers;
}

async function loginPage() {
  const status = $('status');
  // 주소의 error 값은 정해 둔 이름일 때만 문구로 바꿉니다.
  const reason = lookup(LOGIN_ERRORS, params.get('error'));
  if (reason) showStatus(status, reason, 'error');
  let user = null;
  try {
    user = await loadMe();
  } catch (error) {
    showStatus(status, errorText(error), 'error');
  }
  if (user) {
    window.location.replace('/account');
    return;
  }
  const providers = await providerButtons(
    $('providers'),
    (name) => `/api/auth/${name}/start?next=${encodeURIComponent(nextPath())}`,
    (name) => t(`${name.ko}로 로그인`, `Continue with ${name.en}`),
  );
  if (providers.length === 0 && !reason) showStatus(status, t('지금은 로그인을 준비하고 있어요.', 'Sign-in is not available yet.'), 'info');
}

// 연결된 로그인 방식(언제 연결했는지 함께)과, 연결·해제 버튼.
async function renderLinked(user, status) {
  $('linked').replaceChildren(
    ...user.linked.map((item) => {
      const name = providerName(item.provider);
      const date = formatDate(item.linkedAt);
      const label = item.removable ? t(`${name.ko} · ${date} 연결`, `${name.en} · linked ${date}`) : t(`${name.ko} · 처음 가입한 방식`, `${name.en} · joined with this`);
      return fill(el('li', 'tag'), label);
    }),
  );
  const config = await api('GET', '/api/config');
  const missing = config.providers.filter((name) => !user.providers.includes(name));
  const buttons = missing.map((name) => {
    const link = el('a', 'btn btn--quiet');
    link.href = `/api/auth/${name}/start?link=1`;
    fill(link, t(`${providerName(name).ko} 로그인 연결`, `Link ${providerName(name).en}`));
    return link;
  });
  for (const item of user.linked.filter((entry) => entry.removable)) {
    const name = providerName(item.provider);
    const unlink = fill(el('button', 'btn btn--quiet'), t(`${name.ko} 연결 해제`, `Unlink ${name.en}`));
    unlink.type = 'button';
    confirmClick(unlink, t('정말 해제', 'Confirm unlink'), async () => {
      try {
        await api('DELETE', `/api/me/identities/${item.provider}`);
        const fresh = await loadMe(true);
        await renderLinked(fresh, status);
        showStatus(status, t('연결을 해제했어요. 그 방식으로 로그인해 둔 다른 기기는 모두 로그아웃됐어요.', 'Unlinked. Other devices signed in with it were signed out.'), 'ok');
      } catch (error) {
        showStatus(status, errorText(error), 'error');
      }
    });
    buttons.push(unlink);
  }
  $('link-buttons').replaceChildren(...buttons);
}

async function accountPage() {
  const status = $('status');
  let user = null;
  try {
    user = await loadMe();
  } catch (error) {
    showStatus(status, errorText(error), 'error');
    return;
  }
  if (!user) {
    window.location.replace('/login?next=/account');
    return;
  }
  $('panel').hidden = false;
  const nickname = $('nickname');
  nickname.value = user.nickname;
  if (params.get('new') === '1') {
    showStatus(status, t('가입됐어요. 방명록에 보일 닉네임을 정해 주세요.', 'You are signed up. Choose the nickname shown in the guestbook.'), 'info');
    nickname.focus();
    nickname.select();
  } else {
    // 로그인 방식 연결이 거부됐을 때의 이유. 정해 둔 이름일 때만 문구로 바꿉니다.
    const notice = lookup(LOGIN_ERRORS, params.get('notice'));
    if (notice) showStatus(status, notice, 'error');
  }

  $('nickname-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const value = nickname.value.trim();
    if ([...value].length < 1 || [...value].length > 20) {
      showStatus(status, t('닉네임은 1자 이상 20자 이하로 정해 주세요.', 'Nicknames are 1 to 20 characters.'), 'error');
      return;
    }
    try {
      const data = await api('PATCH', '/api/me', { nickname: value });
      nickname.value = data.nickname;
      showStatus(status, t('닉네임을 바꿨어요.', 'Nickname updated.'), 'ok');
    } catch (error) {
      showStatus(status, errorText(error), 'error');
    }
  });

  // 로그아웃·삭제 버튼은 아래의 요청이 실패해도 눌리도록 먼저 연결합니다.
  $('logout').addEventListener('click', async () => {
    try {
      await api('POST', '/api/auth/logout', {});
      window.location.replace('/');
    } catch (error) {
      showStatus(status, errorText(error), 'error');
    }
  });

  // 계정 삭제는 한 번 누른 뒤 3초가 지나 다시 눌러야 실행됩니다(더블클릭으로는 지워지지 않음).
  confirmClick(
    $('delete'),
    t('되돌릴 수 없어요. 3초 뒤 다시 누르면 삭제', 'This cannot be undone. Press again in 3 seconds'),
    async () => {
      try {
        await api('DELETE', '/api/me');
        window.location.replace('/');
      } catch (error) {
        showStatus(status, errorText(error), 'error');
      }
    },
    { delay: 3000 },
  );

  try {
    await renderLinked(user, status);
  } catch (error) {
    showStatus(status, errorText(error), 'error');
  }
}

if (page === 'login') await loginPage();
if (page === 'account') await accountPage();
