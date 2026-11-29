// 로그인 화면과 계정 화면(닉네임 수정, 로그인 방식 연결, 로그아웃, 계정 삭제).
import { $, api, el, errorText, fill, loadMe, showStatus, t } from './common.js';
import { LOGIN_ERRORS } from './messages.js';

const PROVIDER_NAMES = { kakao: t('카카오', 'Kakao'), google: t('구글', 'Google') };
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
    fill(link, label(PROVIDER_NAMES[name] ?? t(name, name)));
    return link;
  });
  container.replaceChildren(...buttons);
  return config.providers;
}

async function loginPage() {
  const status = $('status');
  const reason = LOGIN_ERRORS[params.get('error')];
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
  if (providers.length === 0) showStatus(status, t('지금은 로그인을 준비하고 있어요.', 'Sign-in is not available yet.'), 'info');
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

  // 연결된 로그인 방식과, 아직 연결하지 않은 방식의 연결 버튼.
  const linked = $('linked');
  linked.replaceChildren(...user.providers.map((name) => fill(el('li', 'tag'), PROVIDER_NAMES[name] ?? t(name, name))));
  const config = await api('GET', '/api/config');
  const missing = config.providers.filter((name) => !user.providers.includes(name));
  $('link-buttons').replaceChildren(
    ...missing.map((name) => {
      const link = el('a', 'btn btn--quiet');
      link.href = `/api/auth/${name}/start?link=1`;
      fill(link, t(`${PROVIDER_NAMES[name].ko} 로그인 연결`, `Link ${PROVIDER_NAMES[name].en}`));
      return link;
    }),
  );

  $('logout').addEventListener('click', async () => {
    try {
      await api('POST', '/api/auth/logout', {});
      window.location.replace('/');
    } catch (error) {
      showStatus(status, errorText(error), 'error');
    }
  });

  // 계정 삭제는 한 번 더 눌러야 실행됩니다.
  const remove = $('delete');
  remove.addEventListener('click', async () => {
    if (remove.dataset.armed !== '1') {
      remove.dataset.armed = '1';
      fill(remove, t('되돌릴 수 없어요. 정말 삭제', 'This cannot be undone. Delete'));
      return;
    }
    remove.disabled = true;
    try {
      await api('DELETE', '/api/me');
      window.location.replace('/');
    } catch (error) {
      remove.disabled = false;
      showStatus(status, errorText(error), 'error');
    }
  });
}

if (page === 'login') await loginPage();
if (page === 'account') await accountPage();
