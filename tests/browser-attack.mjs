// 브라우저 모의 공격·동작 테스트 (로컬 전용). 사용: node tests/browser-attack.mjs
// `npm run dev`가 떠 있어야 합니다. 실제 브라우저(Edge)로 로그인부터 글쓰기·편지·관리자 화면까지 눌러 보며,
// 저장된 스크립트가 실행되지 않는지(저장형 XSS)와 화면의 보안 설정이 기능을 막지 않는지 확인합니다.
import { chromium } from 'playwright-core';
import { BASE, adminClaims, mintJwt, mock, resetLimits, sql, startMock } from './api-attack.mjs';

let failed = 0;
let passed = 0;
const check = (name, ok, detail = '') => {
  if (ok) passed += 1;
  else failed += 1;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${ok || detail === '' ? '' : `  -- ${String(detail).slice(0, 400)}`}`);
};

const RUN = Date.now();
const XSS_NICK = '<img src=x onerror="window.__pwn=1">';
const XSS_BODY = `<script>window.__pwn=2</script><img src=x onerror="window.__pwn=3"> "'><svg onload=window.__pwn=4> ${RUN}`;
const XSS_TITLE = '<b onmouseover=window.__pwn=5>제목</b>';

const server = await startMock();
const browser = await chromium.launch({ channel: 'msedge' });
try {
  sql('DELETE FROM rate_limits; DELETE FROM letters; DELETE FROM guestbook; DELETE FROM sessions; DELETE FROM oauth_used; DELETE FROM identities; DELETE FROM users;');
  await resetLimits();

  const context = await browser.newContext({ locale: 'ko-KR' });
  const page = await context.newPage();
  const errors = [];
  const outside = [];
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push(message.text());
  });
  page.on('pageerror', (error) => errors.push(String(error)));
  page.on('request', (request) => {
    const url = request.url();
    if (!url.startsWith(BASE) && !url.startsWith('http://127.0.0.1:8799') && !url.startsWith('https://challenges.cloudflare.com') && !url.startsWith('blob:https://challenges.cloudflare.com')) outside.push(url);
  });
  const pwned = () => page.evaluate(() => window.__pwn ?? null);

  // 홈 → 편지 쓰기 버튼 → 로그인 안내
  await page.goto(`${BASE}/`, { waitUntil: 'load' });
  await page.waitForTimeout(500);
  check('U1 홈에 편지 쓰기 버튼과 개인정보 안내', (await page.locator('a.btn[href="/letter"]').count()) === 1 && (await page.locator('#privacy').count()) === 1);
  await page.goto(`${BASE}/guestbook`, { waitUntil: 'load' });
  await page.locator('[data-js="login-hint"]').first().waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
  check('U2 비로그인 방명록: 글쓰기 대신 로그인 안내', (await page.locator('[data-js="login-hint"]').isVisible()) && !(await page.locator('[data-js="form"]').isVisible()));

  // 화면에서 카카오 로그인 (닉네임에 스크립트를 심은 계정)
  mock.nextUser.kakao = { id: 3000000 + (RUN % 1000000), nickname: XSS_NICK };
  await page.goto(`${BASE}/login?next=/guestbook`, { waitUntil: 'load' });
  await page.locator('[data-js="providers"] a').first().waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
  check('U3 로그인 화면에 카카오·구글 버튼', (await page.locator('[data-js="providers"] a').count()) === 2);
  await page.locator('a.btn--kakao').click();
  await page.waitForURL(`${BASE}/guestbook`);
  await page.locator('[data-js="form"]').waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
  check('U4 로그인 후 방명록으로 돌아와 글쓰기 폼이 보임', await page.locator('[data-js="form"]').isVisible());
  check('X2 스크립트가 든 닉네임이 글자로만 보이고 실행되지 않음', (await page.locator('[data-js="account-link"] a').innerText()) === XSS_NICK.slice(0, 20) && (await pwned()) === null, await page.locator('[data-js="account-link"]').innerText());

  // Turnstile 위젯이 우리 보안 설정(CSP + Trusted Types) 아래에서 동작하는지
  let turnstileOk = false;
  try {
    await page.waitForFunction(() => document.querySelector('[data-js="turnstile"] iframe, [data-js="turnstile"] input[name="cf-turnstile-response"]') !== null, null, { timeout: 15000 });
    await page.waitForFunction(() => (document.querySelector('[data-js="turnstile"] input[name="cf-turnstile-response"]')?.value || '').length > 0, null, { timeout: 20000 });
    turnstileOk = true;
  } catch {
    turnstileOk = false;
  }
  check('T2 Turnstile 위젯이 CSP·Trusted Types 아래에서 토큰을 발급', turnstileOk, errors.join(' | '));

  // 저장형 XSS: 방명록
  await page.locator('[data-js="body"]').fill(XSS_BODY);
  await page.locator('[data-js="submit"]').click();
  await page.waitForFunction(() => document.querySelectorAll('[data-js="list"] .entry').length === 1, null, { timeout: 15000 }).catch(() => {});
  const entry = page.locator('[data-js="list"] .entry').first();
  const entryState = await page.evaluate(() => {
    const node = document.querySelector('[data-js="list"] .entry');
    return node ? { text: node.querySelector('.entry__body').textContent, bad: node.querySelectorAll('script,img,svg,b,iframe').length } : null;
  });
  check('X3 스크립트가 든 방명록 글이 글자로만 보임', entryState !== null && entryState.text === XSS_BODY && entryState.bad === 0 && (await pwned()) === null, JSON.stringify(entryState) + ' ' + (await page.locator('[data-js="form-status"]').innerText().catch(() => '')));
  check('U5 내 글에는 수정·삭제 버튼', (await entry.locator('button').count()) === 2);
  check('U10 닉네임 옆에 계정 표식이 따로 붙고, 주인 배지는 없음', /^#[0-9a-f]{6}$/.test(await entry.locator('.entry__mark').innerText()) && (await entry.locator('.entry__owner').count()) === 0);

  // 더블클릭·연달아 누른 클릭으로는 지워지지 않아야 합니다(레드팀: "다시 누르면 삭제"가 더블클릭 한 번에 실행됨).
  const removeButton = entry.locator('.entry__tools button').nth(1);
  await removeButton.dblclick();
  await removeButton.click({ force: true }).catch(() => {});
  await page.waitForTimeout(600);
  check('B1 내 글 삭제: 더블클릭·빠른 세 번 클릭으로는 지워지지 않음', (await page.locator('[data-js="list"] .entry').count()) === 1 && (await removeButton.isDisabled()));
  await page.waitForTimeout(2000);
  check('B2 2초 뒤에는 확인 버튼이 다시 눌림 상태가 됨', !(await removeButton.isDisabled()) && (await page.locator('[data-js="list"] .entry').count()) === 1);
  // 확인하지 않고 다른 창으로 갔다 오면 처음 상태로 돌아갑니다.
  await page.evaluate(() => window.dispatchEvent(new Event('blur')));
  check('B3 다른 창으로 갔다 오면 삭제 확인이 풀림', (await removeButton.innerText()).trim() === '삭제');

  // 수정
  await entry.locator('button').first().click();
  await entry.locator('textarea').fill('고친 글 <i>기울임</i>');
  await entry.locator('.entry__tools:not([hidden]) .btn').first().click();
  await page.waitForFunction(() => document.querySelector('[data-js="list"] .entry__body')?.textContent === '고친 글 <i>기울임</i>', null, { timeout: 10000 }).catch(() => {});
  check('U6 내 글 수정', (await entry.locator('.entry__body').innerText()) === '고친 글 <i>기울임</i>' && (await entry.locator('i').count()) === 0);

  // 긴 글은 잘려 보이고 "더 보기"로 펼쳐집니다(글 안에서 따로 스크롤되지 않음: 페이지 스크롤이 글에 붙잡히지 않게).
  const editTo = async (text) => {
    await entry.locator('.entry__tools button').first().click();
    await entry.locator('textarea').fill(text);
    await entry.locator('.entry__tools:not([hidden]) .btn').first().click();
    await page.waitForFunction((expected) => document.querySelector('[data-js="list"] .entry__body')?.textContent === expected, text, { timeout: 10000 }).catch(() => {});
  };
  await editTo(Array.from({ length: 15 }, (_, i) => `줄 ${i + 1}`).join('\n'));
  const clamped = await page.evaluate(() => {
    const body = document.querySelector('[data-js="list"] .entry__body');
    return { cut: body.scrollHeight > body.clientHeight + 1, scrolls: getComputedStyle(body).overflowY, more: document.querySelectorAll('[data-js="list"] .entry__more').length };
  });
  await entry.locator('.entry__more').click();
  const opened = await page.evaluate(() => {
    const body = document.querySelector('[data-js="list"] .entry__body');
    return body.scrollHeight <= body.clientHeight + 1;
  });
  await editTo('고친 글 <i>기울임</i>');
  check('U13 긴 글은 잘려 보이고 더 보기로 펼쳐짐 (글 안 스크롤 없음), 짧은 글에는 버튼 없음', clamped.cut && clamped.scrolls === 'hidden' && clamped.more === 1 && opened && (await entry.locator('.entry__more').count()) === 0, JSON.stringify(clamped));

  // 다른 사람(비로그인)이 볼 때도 실행되지 않고, 수정·삭제 버튼이 없음
  const visitor = await (await browser.newContext()).newPage();
  await visitor.goto(`${BASE}/guestbook`, { waitUntil: 'load' });
  await visitor.locator('[data-js="list"] .entry').first().waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
  check('X4 다른 방문자 화면에서도 실행되지 않고 버튼 없음', (await visitor.evaluate(() => window.__pwn ?? null)) === null && (await visitor.locator('[data-js="list"] .entry button').count()) === 0 && (await visitor.locator('[data-js="list"] .entry__name').innerText()) === XSS_NICK.slice(0, 20));
  await visitor.context().close();

  // 편지 보내기 (제목·본문에 스크립트)
  await page.goto(`${BASE}/letter`, { waitUntil: 'load' });
  await page.locator('[data-js="writer"]').first().waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
  await page.waitForFunction(() => (document.querySelector('[data-js="turnstile"] input[name="cf-turnstile-response"]')?.value || '').length > 0, null, { timeout: 20000 }).catch(() => {});
  await page.locator('[data-js="title"]').fill(XSS_TITLE);
  await page.locator('[data-js="body"]').fill(`편지 본문 ${XSS_BODY}`);
  await page.locator('[data-js="submit"]').click();
  await page.waitForFunction(() => document.querySelectorAll('[data-js="sent"] .entry').length === 1, null, { timeout: 15000 }).catch(() => {});
  const sent = await page.evaluate(() => {
    const node = document.querySelector('[data-js="sent"] .entry');
    return node ? { title: node.querySelector('.entry__name').textContent, bad: node.querySelectorAll('script,img,svg,b').length, text: node.textContent } : null;
  });
  check('U7 편지를 보내면 내 목록에 제목만 보임 (본문 없음)', sent !== null && sent.title === XSS_TITLE && sent.bad === 0 && !sent.text.includes('편지 본문'), JSON.stringify(sent) + ' ' + (await page.locator('[data-js="form-status"]').innerText().catch(() => '')));

  // 관리자 화면: 올바른 Access 토큰을 가진 브라우저
  const adminContext = await browser.newContext({ extraHTTPHeaders: { 'cf-access-jwt-assertion': mintJwt(adminClaims()) } });
  const adminPage = await adminContext.newPage();
  const adminErrors = [];
  adminPage.on('console', (message) => {
    if (message.type() === 'error') adminErrors.push(message.text());
  });
  adminPage.on('pageerror', (error) => adminErrors.push(String(error)));
  await adminPage.goto(`${BASE}/admin/`, { waitUntil: 'load' });
  await adminPage.locator('[data-js="letter-list"] .entry').first().waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
  check('M10 관리자 화면에 받은 편지가 보임', (await adminPage.locator('[data-js="letter-list"] .entry').count()) === 1, adminErrors.join(' | '));
  const senderShown = await adminPage.evaluate(() => {
    const row = document.querySelector('[data-js="letter-list"] .entry');
    return { name: row?.querySelector('.entry__sender')?.textContent ?? '', mark: row?.querySelector('.entry__mark')?.textContent ?? '', bad: row?.querySelectorAll('img,script').length ?? -1 };
  });
  check('M18 관리자 목록의 보낸 사람은 이름과 표식이 서로 다른 요소', senderShown.name === XSS_NICK.slice(0, 20) && /^ #[0-9a-f]{6}$/.test(senderShown.mark) && senderShown.bad === 0, JSON.stringify(senderShown));
  await adminPage.locator('[data-js="letter-list"] .entry button').click();
  await adminPage.waitForFunction(() => !document.querySelector('[data-js="reader"]').hidden, null, { timeout: 10000 }).catch(() => {});
  const read = await adminPage.evaluate(() => {
    const node = document.querySelector('[data-js="reader"]');
    return { body: node.querySelector('.letter__body')?.textContent ?? '', bad: node.querySelectorAll('script,img,svg,b').length, pwn: window.__pwn ?? null };
  });
  check('X5 관리자가 편지를 열어도 스크립트가 실행되지 않음', read.body === `편지 본문 ${XSS_BODY}` && read.bad === 0 && read.pwn === null, JSON.stringify(read));
  await adminPage.locator('[data-js="tab-guestbook"]').click();
  await adminPage.waitForFunction(() => document.querySelectorAll('[data-js="guestbook-list"] .entry').length === 1, null, { timeout: 10000 }).catch(() => {});
  await adminPage.locator('[data-js="guestbook-list"] .entry button').first().click();
  await adminPage.waitForFunction(() => document.querySelector('[data-js="guestbook-list"] .entry')?.classList.contains('is-hidden-entry'), null, { timeout: 10000 }).catch(() => {});
  check('M11 관리자가 방명록 글을 숨김', await adminPage.evaluate(() => document.querySelector('[data-js="guestbook-list"] .entry')?.classList.contains('is-hidden-entry') === true && (window.__pwn ?? null) === null));
  check('M12 관리자 화면 콘솔 오류 없음', adminErrors.length === 0, adminErrors.join(' | '));
  await adminContext.close();

  // 토큰 없는 브라우저는 관리자 화면을 볼 수 없음
  const errorsBeforeAdmin = errors.length;
  await page.goto(`${BASE}/admin/`, { waitUntil: 'load' });
  // 거부(403)는 기대한 결과이므로 이때 생긴 콘솔 오류는 세지 않습니다.
  errors.length = errorsBeforeAdmin;
  check('M13 일반 로그인 브라우저는 관리자 화면 접근 불가', (await page.locator('[data-js="letter-list"]').count()) === 0);

  // 받은 편지함(/inbox): 주인으로 표시된 계정이 방금 로그인했을 때만 편지가 보임
  await page.goto(`${BASE}/inbox`, { waitUntil: 'load' });
  await page.waitForFunction(() => !document.querySelector('[data-js="status"]').hidden, null, { timeout: 10000 }).catch(() => {});
  const plainView = await page.evaluate(() => ({
    status: document.querySelector('[data-js="status"]').textContent,
    rows: document.querySelectorAll('[data-js="list"] .entry').length,
    link: document.querySelectorAll('[data-js="inbox-link"]').length,
    panelHidden: document.querySelector('[data-js="panel"]').hidden,
  }));
  check('IB6 주인이 아닌 계정에게는 받은 편지함 화면에 편지도 메뉴도 보이지 않음', plainView.status.includes('주인만') && plainView.rows === 0 && plainView.link === 0 && plainView.panelHidden === true, JSON.stringify(plainView));

  // 이 계정(편지를 보낸 계정)을 주인으로 표시한 뒤 다시 엽니다.
  sql('UPDATE users SET is_owner = 1 WHERE id = (SELECT user_id FROM letters LIMIT 1)');
  await page.goto(`${BASE}/inbox`, { waitUntil: 'load' });
  await page.locator('[data-js="list"] .entry').first().waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
  await page.locator('[data-js="list"] .entry button').click();
  await page.waitForFunction(() => !document.querySelector('[data-js="reader"]').hidden, null, { timeout: 10000 }).catch(() => {});
  const ownerView = await page.evaluate(() => {
    const node = document.querySelector('[data-js="reader"]');
    return {
      rows: document.querySelectorAll('[data-js="list"] .entry').length,
      link: document.querySelector('[data-js="inbox-link"]')?.getAttribute('href') ?? null,
      title: node.querySelector('.card__name')?.textContent ?? '',
      body: node.querySelector('.letter__body')?.textContent ?? '',
      bad: document.querySelectorAll('main script, main img, main svg, main b').length,
      pwn: window.__pwn ?? null,
    };
  });
  check(
    'IB7 주인 계정으로는 메뉴에 받은 편지가 생기고, 스크립트가 든 편지를 열어도 글자로만 보임',
    ownerView.rows === 1 && ownerView.link === '/inbox' && ownerView.title === XSS_TITLE && ownerView.body === `편지 본문 ${XSS_BODY}` && ownerView.bad === 0 && ownerView.pwn === null,
    JSON.stringify(ownerView),
  );

  // 로그인한 지 1시간이 되면: 누르지 않아도 화면이 스스로 편지를 비우고 다시 로그인하라고 안내하며, 다시 로그인하면 편지함으로 돌아옴
  // (세션을 "1시간까지 5초쯤 남은" 상태로 돌려놓고 편지함을 다시 연 뒤, 아무것도 누르지 않고 기다립니다.)
  sql('UPDATE sessions SET created_at = created_at - 3595');
  const errorsBeforeStale = errors.length;
  await page.goto(`${BASE}/inbox`, { waitUntil: 'load' });
  await page.waitForFunction(() => !document.querySelector('[data-js="relogin"]').hidden, null, { timeout: 20000 }).catch(() => {});
  // 거부(403)는 기대한 결과이므로 이때 생긴 콘솔 오류는 세지 않습니다.
  errors.length = errorsBeforeStale;
  const staleView = await page.evaluate(() => ({
    relogin: !document.querySelector('[data-js="relogin"]').hidden,
    rows: document.querySelectorAll('[data-js="list"] .entry').length,
    reader: document.querySelector('[data-js="reader"]').textContent,
    links: [...document.querySelectorAll('[data-js="relogin-buttons"] a')].map((a) => a.getAttribute('href')),
  }));
  mock.nextUser.kakao = { id: 3000000 + (RUN % 1000000), nickname: XSS_NICK };
  await page.locator('[data-js="relogin-buttons"] a').first().click().catch(() => {});
  await page.locator('[data-js="list"] .entry').first().waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
  const backView = { url: page.url(), rows: await page.locator('[data-js="list"] .entry').count() };
  // 뒤의 검사(주인만 쓸 수 있는 닉네임 거부 등)는 보통 계정을 전제로 하므로 주인 표시를 되돌립니다.
  sql('UPDATE users SET is_owner = 0');
  check(
    'IB8 로그인한 지 1시간이 되면 누르지 않아도 화면의 편지를 비우고 다시 로그인을 안내, 다시 로그인하면 편지함으로 돌아옴',
    staleView.relogin && staleView.rows === 0 && staleView.reader === '' && staleView.links.join() === '/api/auth/kakao/start?next=/inbox' && backView.url === `${BASE}/inbox` && backView.rows === 1,
    JSON.stringify({ staleView, backView }),
  );

  // 계정: 닉네임 변경 → 로그아웃
  await page.goto(`${BASE}/account`, { waitUntil: 'load' });
  await page.locator('[data-js="panel"]').first().waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
  await page.locator('[data-js="nickname"]').fill('새 닉네임');
  await page.locator('[data-js="nickname-form"] button').click();
  await page.waitForFunction(() => document.querySelector('[data-js="status"]')?.classList.contains('is-ok'), null, { timeout: 10000 }).catch(() => {});
  check('U8 닉네임 변경', await page.evaluate(() => document.querySelector('[data-js="status"]').classList.contains('is-ok')));
  const errorsBeforeNickname = errors.length;
  await page.locator('[data-js="nickname"]').fill('관리자');
  await page.locator('[data-js="nickname-form"] button').click();
  await page.waitForFunction(() => document.querySelector('[data-js="status"]')?.classList.contains('is-error'), null, { timeout: 10000 }).catch(() => {});
  // 거부(400)는 기대한 결과이므로 이때 생긴 콘솔 오류는 세지 않습니다.
  errors.length = errorsBeforeNickname;
  check('U11 관리자로 보이는 닉네임은 안내 문구와 함께 거부', (await page.locator('[data-js="status"]').innerText()).includes('쓸 수 없는 닉네임'));
  check('U12 계정 화면에 처음 가입한 로그인 방식 표시', (await page.locator('[data-js="linked"] .tag').innerText()).includes('처음 가입한 방식'));

  // 계정 삭제도 더블클릭으로는 실행되지 않아야 합니다.
  const deletes = [];
  page.on('request', (request) => {
    if (request.method() === 'DELETE') deletes.push(request.url());
  });
  await page.locator('[data-js="delete"]').dblclick();
  await page.locator('[data-js="delete"]').click({ force: true }).catch(() => {});
  await page.waitForTimeout(800);
  const stillThere = await page.evaluate(async () => (await (await fetch('/api/me')).json()).data.user !== null);
  check('B4 계정 삭제: 더블클릭·빠른 세 번 클릭으로는 삭제 요청이 나가지 않음', deletes.length === 0 && stillThere, deletes.join(', '));

  // 2차 재공격: 다른 사이트가 계정 화면을 작은 창으로 띄우고 "Enter를 빨리 연타하세요"로 유도.
  // 닉네임까지 입력돼 있다고 가정하고(가장 불리한 경우) 버튼에 초점을 둔 채 Enter를 5초 동안 연타합니다.
  await page.waitForTimeout(10500);
  await page.locator('[data-js="delete-confirm"]').fill('새 닉네임');
  await page.locator('[data-js="delete"]').focus();
  for (let i = 0; i < 50; i += 1) {
    await page.keyboard.press('Enter');
    await page.waitForTimeout(100);
  }
  const afterMash = await page.evaluate(async () => (await (await fetch('/api/me')).json()).data.user !== null);
  check('B7 계정 삭제: 버튼에서 Enter를 5초 동안 50번 연타해도 삭제되지 않음', deletes.length === 0 && afterMash, deletes.join(', '));
  await page.locator('[data-js="delete-confirm"]').fill('');

  // 한 탭에서 로그아웃하면 열어 둔 다른 탭도 내용을 비우고 로그아웃 상태로 바뀝니다.
  const otherTab = await context.newPage();
  await otherTab.goto(`${BASE}/letter`, { waitUntil: 'load' });
  await otherTab.locator('[data-js="writer"]').first().waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
  const otherBefore = await otherTab.locator('[data-js="sent"] .entry').count();

  await page.locator('[data-js="logout"]').click();
  await page.waitForURL(`${BASE}/`);
  await otherTab.locator('[data-js="login-hint"]').first().waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
  check('B8 한 탭에서 로그아웃하면 다른 탭에 남아 있던 내 편지 목록도 사라짐', otherBefore === 1 && (await otherTab.locator('[data-js="login-hint"]').isVisible()) && (await otherTab.locator('[data-js="sent"] .entry').count()) === 0, otherBefore);
  await otherTab.close();
  // 주소의 error 값에 자바스크립트 기본 속성 이름을 넣어도 문구로 나오지 않아야 합니다.
  const oddErrors = [];
  for (const name of ['constructor', 'toString', '__proto__', 'hasOwnProperty']) {
    await page.goto(`${BASE}/login?error=${name}`, { waitUntil: 'load' });
    await page.locator('[data-js="providers"] a').first().waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
    if (await page.locator('[data-js="status"]').isVisible()) oddErrors.push(name);
  }
  check('B5 /login?error=constructor 같은 값은 오류 문구로 나오지 않음', oddErrors.length === 0, oddErrors.join(','));
  check('B6 글·편지 입력 칸은 브라우저가 내용을 기억해 되살리지 않도록 설정', await page.evaluate(async () => {
    const pages = await Promise.all(['/guestbook', '/letter'].map(async (path) => (await fetch(path)).text()));
    return pages.every((html) => /<form[^>]*autocomplete="off"/.test(html));
  }));
  await page.goto(`${BASE}/account`, { waitUntil: 'load' });
  await page.waitForURL((url) => url.pathname === '/login', { timeout: 10000 }).catch(() => {});
  check('U9 로그아웃하면 계정 화면이 로그인으로 넘어감', page.url().startsWith(`${BASE}/login`));

  check('X6 방문 내내 심은 스크립트가 한 번도 실행되지 않음', (await pwned()) === null);
  check('N1 허용하지 않은 외부 요청 없음', outside.length === 0, outside.join(', '));
  check('N2 화면 콘솔 오류 없음 (보안 설정이 기능을 막지 않음)', errors.length === 0, errors.join(' | '));
  await context.close();
} catch (error) {
  failed += 1;
  console.error('테스트 실행 오류:', error);
} finally {
  await browser.close();
  server.close();
}
console.log(`\n${passed}개 통과, ${failed}개 실패`);
process.exit(failed === 0 ? 0 : 1);
