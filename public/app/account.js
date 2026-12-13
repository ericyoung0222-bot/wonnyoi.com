// 로그인 화면과 계정 화면(닉네임 수정, 로그인 방식 연결·해제, 로그아웃, 계정 삭제).
import { $, announceSignOut, api, confirmClick, el, errorText, fill, formatDate, loadMe, lookup, showInboxLink, showStatus, t } from './common.js';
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
  // 이미 로그인한 사람은 계정 화면으로 보냅니다. 다만 다시 로그인하다 실패해 돌아온 경우(error 값)에는
  // 실패한 이유를 읽을 수 있게 이 화면에 둡니다.
  if (user && !reason) {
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
  showInboxLink(user);
  const nickname = $('nickname');
  nickname.value = user.nickname;
  let currentNickname = user.nickname;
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
      currentNickname = data.nickname;
      showStatus(status, t('닉네임을 바꿨어요.', 'Nickname updated.'), 'ok');
    } catch (error) {
      showStatus(status, errorText(error), 'error');
    }
  });

  // 로그아웃·삭제 버튼은 아래의 요청이 실패해도 눌리도록 먼저 연결합니다.
  $('logout').addEventListener('click', async () => {
    try {
      await api('POST', '/api/auth/logout', {});
      // 열어 둔 다른 탭에도 알려, 그 탭에 남아 있는 내 닉네임·목록을 비웁니다.
      announceSignOut();
      window.location.replace('/');
    } catch (error) {
      showStatus(status, errorText(error), 'error');
    }
  });

  // 계정 삭제는 세 겹으로 확인합니다.
  //  1) 아래 칸에 지금 닉네임을 그대로 입력해야 버튼이 눌립니다(버튼만 연달아 눌러서는 지워지지 않음).
  //  2) 한 번 누른 뒤, 아무것도 누르지 않고 3초가 지나 다시 눌러야 합니다.
  //  3) 서버는 로그인한 지 10분 안의 세션에서만 받아 줍니다.
  const remove = $('delete');
  const typed = $('delete-confirm');
  remove.addEventListener('click', (event) => {
    if (typed.value.trim() === currentNickname) return;
    // 닉네임이 맞지 않으면 아래의 확인 절차로 넘어가지 않습니다.
    event.stopImmediatePropagation();
    showStatus(status, t('계정을 삭제하려면 삭제 확인 칸에 지금 닉네임을 그대로 입력해 주세요.', 'To delete your account, type your current nickname in the confirmation field.'), 'error');
  });
  confirmClick(
    remove,
    t('되돌릴 수 없어요. 3초 뒤 다시 누르면 삭제', 'This cannot be undone. Press again in 3 seconds'),
    async () => {
      try {
        await api('DELETE', '/api/me');
        announceSignOut();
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
