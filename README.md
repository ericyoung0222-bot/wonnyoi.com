# wonnyoi.com

신원영(Shin Wonyoung)의 소개 페이지 + 방명록 + 군대 편지함입니다. https://wonnyoi.com/

Cloudflare Workers(코드) + Static Assets(화면 파일) + D1(DB)로 동작합니다. 프레임워크와 빌드 단계가 없습니다.

## 폴더

| 위치 | 내용 |
|---|---|
| `public/` | 화면 파일. Cloudflare가 그대로 내보냅니다 |
| `public/index.html`, `main.js`, `projects.js` | 소개 페이지. **프로젝트 카드는 `projects.js`만 고치면 추가됩니다** |
| `public/guestbook.html`, `letter.html`, `login.html`, `account.html` | 방명록, 편지 쓰기, 로그인, 계정 |
| `public/inbox.html` | 받은 편지함. 주인으로 표시한 계정으로 로그인했을 때만 편지가 보입니다 |
| `public/admin/index.html` | 관리자 화면 (Cloudflare Access 뒤) |
| `public/app/` | 위 화면들의 스크립트 |
| `public/_headers` | 화면 파일에 붙는 보안 헤더 |
| `src/` | Worker 코드. `/api/*`와 `/admin`만 처리합니다 |
| `migrations/` | DB 스키마 |
| `tests/` | 모의 공격 테스트 |
| `wrangler.jsonc` | Cloudflare 설정 (비밀값 없음) |

## 로컬에서 실행

Node 22.13 이상이 필요합니다.

```
npm install
npm run db:local
npm run dev
```

`http://localhost:8787`에서 열립니다. 로컬 설정은 `.dev.vars`(git에 올라가지 않음)에 있고, 모의 로그인 서버 주소와 Turnstile 테스트 키가 들어 있습니다. `.dev.vars`가 없으면 `.dev.vars.example`을 복사해 값을 채웁니다.

## 테스트

첫 줄(오프라인)만 빼고 `npm run dev`가 떠 있는 상태에서 실행합니다.

| 명령 | 내용 |
|---|---|
| `node tests/offline-attack.mjs` | 서버 없이 실행. 실서비스 설정, 긴급 차단 스위치, 시간이 흘러야 드러나는 제한, 카카오 연결 해제 알림(웹훅)의 위조·재전송·순서·로그인과 겹치는 순간, 받은 편지함의 1시간 조건과 끄는 스위치를 확인 (44가지) |
| `node tests/api-attack.mjs` | API 공격 162가지. 모의 카카오·구글·Turnstile·Access 서버를 스스로 띄웁니다 |
| `node tests/browser-attack.mjs` | 실제 브라우저(Edge)로 로그인·글쓰기·편지·관리자 화면·받은 편지함을 눌러 보며 저장형 XSS와 화면 동작 확인 (37가지) |
| `node tests/home-attack.cjs` | 소개 페이지에 대한 주입·프레임 공격 |
| `npm test` | 위 넷을 차례로 |
| `npm run test:live` | 실서버에서 로그인 없이 할 수 있는 공격과 응답 헤더 검사 |
| `npm run check:secrets` | git에 올라가는 파일에 비밀값이 없는지 검사. **커밋 전에 실행** |

## 처음 배포할 때 직접 해야 하는 일

비밀값은 터미널이나 Cloudflare 화면에 **직접** 입력합니다. 코드, 이 문서, 대화창 어디에도 적지 않습니다.

### 1. 카카오 로그인 앱

1. https://developers.kakao.com → 로그인 → **앱** → **앱 생성**
2. **[앱] > [플랫폼 키] > [REST API 키]**: 키 값이 `KAKAO_CLIENT_ID`입니다
3. 같은 화면의 **카카오 로그인 리다이렉트 URI**에 `https://wonnyoi.com/api/auth/kakao/callback` 등록
4. 같은 화면의 **클라이언트 시크릿**: 값이 `KAKAO_CLIENT_SECRET`입니다 (기본으로 켜져 있음)
5. **[카카오 로그인] > [사용 설정]**: 상태를 **ON**
6. **[카카오 로그인] > [동의항목] > [개인정보]**: **닉네임**만 **필수 동의**로. 이메일·프로필 사진은 설정하지 않습니다
7. (주소 전환 뒤) **[앱] > [웹훅] > [계정 상태 변경 웹훅] > 웹훅 등록**: 웹훅 URL에 `https://wonnyoi.com/api/webhooks/kakao`, 변경 이벤트는 **User Unlinked**. 등록한 뒤 **[도구] > [웹훅 테스트]**로 한 번 보내 보고, Workers 로그(`security_event`)에 `webhook_rejected`가 남지 않는지 확인합니다(남았다면 `detail`에 이유가 있습니다). 어드민 키를 쓰는 예전 "연결 해제 웹훅"은 등록하지 않습니다
   - 웹훅 테스트는 앱에 연결된 카카오계정으로만 보낼 수 있습니다. 먼저 `https://wonnyoi.com/login`에서 그 카카오계정으로 한 번 로그인합니다
   - User Unlinked 테스트는 진짜 알림과 똑같이 처리됩니다. 그 카카오계정으로 만든 사이트 계정(글·편지 포함)이 실제로 지워지므로, 글을 쓰거나 주인 계정으로 표시하기 **전에** 보내고, 끝난 뒤 다시 로그인합니다

### 2. 구글 로그인 앱

1. https://console.cloud.google.com → 프로젝트 선택(또는 새로 만들기) → **Google Auth Platform**
2. **Branding**: 앱 이름, 지원 이메일, 승인된 도메인에 `wonnyoi.com`
3. **Audience**: 사용자 유형 **외부**, 준비되면 **앱 게시**
4. **Clients** → **Create client** → 유형 **웹 애플리케이션** → 승인된 리디렉션 URI에 `https://wonnyoi.com/api/auth/google/callback`
5. 만들어진 클라이언트 ID가 `GOOGLE_CLIENT_ID`, 시크릿이 `GOOGLE_CLIENT_SECRET`입니다. **시크릿은 만들 때 한 번만 보입니다**

### 3. Cloudflare

1. 터미널에서 로그인: `npx wrangler login`
2. DB 만들기: `npx wrangler d1 create wonnyoi` → 출력된 `database_id`를 `wrangler.jsonc`에 넣습니다 (비밀값 아님)
3. 스키마 적용: `npm run db:remote` (`migrations/`의 파일을 순서대로 적용합니다)
4. **Turnstile**: Cloudflare 대시보드 → **Turnstile** → **Add widget** → 호스트 이름 `wonnyoi.com`, 모드 Managed. Site Key가 `TURNSTILE_SITE_KEY`, Secret Key가 `TURNSTILE_SECRET`입니다
5. **Access**: **Zero Trust**(처음 열면 요금제를 고르라고 합니다. **Free**를 고르면 되고, 0원이어도 결제 수단 확인 화면을 한 번 거칩니다) → **Integrations > Identity providers**에 **One-time PIN** 추가 → **Access controls > Applications > Create new application > Self-hosted**
   - 공개 호스트 이름 두 개: 도메인 `wonnyoi.com` + 경로 `admin`, 도메인 `wonnyoi.com` + 경로 `api/admin`
   - 정책: **Allow**, Include **Emails** = 내 이메일 하나
   - 만든 뒤 보이는 **Application Audience (AUD) Tag**가 `ACCESS_AUD`, 팀 주소 `https://<팀이름>.cloudflareaccess.com`이 `ACCESS_TEAM_DOMAIN`(끝에 `/` 없이)

### 4. 설정값 넣기

비밀이 아닌 값은 `wrangler.jsonc`의 `vars`에 넣습니다: `KAKAO_CLIENT_ID`, `GOOGLE_CLIENT_ID`, `TURNSTILE_SITE_KEY`, `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`.

비밀값은 하나씩 아래 명령을 실행하고, 물어볼 때 값을 붙여 넣습니다.

```
npx wrangler secret put SESSION_SECRET
npx wrangler secret put LETTER_KEY
npx wrangler secret put KAKAO_CLIENT_SECRET
npx wrangler secret put GOOGLE_CLIENT_SECRET
npx wrangler secret put TURNSTILE_SECRET
npx wrangler secret put ADMIN_EMAIL
```

`ADMIN_EMAIL`(관리자 화면에 들어갈 수 있는 이메일 하나)은 비밀번호 같은 값은 아니지만, 이 저장소가 공개라서 `wrangler.jsonc`에 적지 않고 같은 방법으로 넣습니다. 넣지 않으면 관리자 화면은 누구에게도 열리지 않습니다.

`SESSION_SECRET`과 `LETTER_KEY`는 직접 만드는 무작위 값입니다. 아래 명령이 32바이트 값을 하나 출력합니다. 두 번 실행해 서로 다른 값을 씁니다.

```
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
```

**`LETTER_KEY`는 비밀번호 관리자에 꼭 보관하세요.** 이 값을 잃으면 받은 편지를 다시는 읽을 수 없습니다.

### 5. 배포와 주소 전환

> 이 전환은 2026-12-12에 끝났습니다. 지금 `wonnyoi.com`은 이 Worker가 내보내고, 고칠 때는 `main`에서 고쳐 `npm run deploy`로 올립니다. 이 저장소의 GitHub Pages는 꺼져 있고, 다시 켜면 안 됩니다(아래 이유). 아래는 같은 구성을 처음부터 다시 만들 때의 순서입니다.

**순서를 지켜야 합니다.** 이 코드를 `main`에 올리는 것은 맨 마지막(4번 뒤)입니다. GitHub Pages가 켜진 채로 `main`에 올리면 Pages가 저장소 맨 위 폴더를 그대로 내보내서, 첫 화면이 404가 되고 `src/`·`migrations/`가 사이트에 노출됩니다. (전환 때는 `feat/guestbook`이라는 작업 브랜치에서 진행했고, 끝난 뒤 `main`에 합치고 지웠습니다.)

1. 작업 브랜치에서 `npm run deploy` → 오류 없이 끝나는지만 확인 (workers.dev 주소는 Access를 거치지 않아 꺼 두었으므로, 이 단계에서는 아직 접속할 주소가 없습니다)
   - 계정에서 Worker를 처음 올릴 때 정리 작업(cron) 등록이 오류 10063으로 실패하면, Cloudflare 대시보드의 **Workers & Pages** 화면을 한 번 연 뒤 다시 배포합니다(계정의 workers.dev 이름이 그때 만들어집니다)
2. Cloudflare **Rules → Transform Rules → Modify Response Header**의 "Security headers" 규칙을 둘로 나눕니다. 지금 규칙은 모든 호스트에 같은 헤더를 붙이는데, Worker가 직접 붙이는 값과 다릅니다. 이 규칙은 Worker의 응답에도 적용되므로, 그대로 두면 Worker의 더 엄격한 값이 덮이거나 같은 헤더가 두 번 붙습니다(전환 뒤 6번에서 실제 응답으로 확인합니다).
   - `music.wonnyoi.com`용: 조건 `http.host eq "music.wonnyoi.com"`, 값은 지금 그대로 (곡찾기의 구글 로그인 팝업 때문에 `Cross-Origin-Opener-Policy: same-origin-allow-popups`가 필요합니다)
   - `wonnyoi.com`용: 조건 `http.host eq "wonnyoi.com"`, 모두 **Set static**으로, `Cross-Origin-Opener-Policy`는 `same-origin`, `Content-Security-Policy` 줄은 뺍니다 (화면과 API가 각자 더 엄격한 값을 붙입니다)
   - 규칙을 통째로 지우면 안 됩니다. 곡찾기는 모든 보안 헤더를 이 규칙에서 받습니다.
3. Cloudflare DNS에서 `wonnyoi.com`의 기존 CNAME 레코드(`ericyoung0222-bot.github.io`) 삭제 → 바로 이어서 `wrangler.jsonc`에 `"routes": [{ "pattern": "wonnyoi.com", "custom_domain": true }]` 추가 후 `npm run deploy`. 이 사이 잠깐은 사이트가 열리지 않습니다. (레코드를 먼저 지우지 않으면 배포가 오류 100117 "already has externally managed DNS records"로 멈춥니다.)
   - DNS의 `_github-pages-challenge-…` TXT 레코드는 지우지 않습니다. 곡찾기(`music.wonnyoi.com`)가 계속 GitHub Pages에 있어서 필요합니다.
4. GitHub 저장소 Settings → Pages에서 Pages 끄기 (Source를 None으로)
5. 작업 브랜치를 `main`에 합치기
6. `npm run test:live`로 확인하고, 응답 헤더를 직접 봅니다: `curl -sI https://wonnyoi.com/`, `curl -sI https://wonnyoi.com/api/config`에서 `cross-origin-opener-policy: same-origin`이 한 줄만 나오고, API 응답의 `content-security-policy`가 `default-src 'none'`으로 시작해야 합니다.

### 6. 주인 계정 표시

배포 뒤 한 번만 합니다.

1. `https://wonnyoi.com/login`에서 내 카카오(또는 구글)로 로그인
2. 같은 브라우저로 `https://wonnyoi.com/admin` → 맨 아래 **주인 계정** → **지금 로그인한 계정을 주인으로 표시**
3. 이제 방명록의 내 글에만 "주인" 배지가 붙고, `원영`·`신원영`·`관리자` 같은 이름은 이 계정만 쓸 수 있습니다. `/account`에서 닉네임을 정합니다.
4. 이 계정으로 로그인하면 메뉴에 **받은 편지**(`/inbox`)가 생깁니다. 아래 "운영"의 **받은 편지 읽기**를 봅니다.

## 운영

- **긴급 차단:** Cloudflare 대시보드 → Workers → `wonnyoi` → Settings → Variables에서 아래 값을 `false`로 바꿉니다. 복무 중에도 휴대폰으로 바꿀 수 있습니다.

  | 값 | 끄면 막히는 것 |
  |---|---|
  | `WRITES_ENABLED` | 새 글·편지·수정·닉네임 변경. 보안 기록도 DB 대신 로그에만 남깁니다(계정 삭제, 로그인 방식 연결·해제, 주인 지정 기록은 예외로 계속 DB에 남김) |
  | `SIGNUPS_ENABLED` | 새 가입, 로그인 방식 연결 |
  | `LOGINS_ENABLED` | 로그인 자체. 이미 로그인한 사람은 그대로 쓸 수 있습니다 |
  | `OWNER_INBOX_ENABLED` | 주인 계정의 받은 편지함(`/inbox`). 끄면 편지는 `/admin`에서만 읽힙니다 |

  누군가 요청을 퍼부어 DB 쓰기 한도를 깎는 것 같으면 셋 다 끕니다. 그러면 DB에 쓰는 길이 로그인한 사람의 로그아웃·삭제와 카카오가 서명해 보낸 연결 해제 알림만 남습니다.
- **받은 편지 읽기:** 두 가지 길이 있습니다.
  - `/inbox`: 주인으로 표시한 계정으로 사이트에 로그인하면 메뉴에 **받은 편지**가 생깁니다. **로그인한 지 1시간 안에만** 열리고, 1시간이 되면 화면이 띄워 둔 편지를 스스로 비운 뒤 다시 로그인하는 버튼을 보여 줍니다. 읽기만 됩니다.
  - `/admin`: Cloudflare Access(이메일로 오는 코드)를 거치는 관리자 화면. 편지 읽기에 더해 전체 PDF 내보내기, 방명록 글 숨김·삭제, 주인 계정 표시를 합니다.
  - `/inbox`는 Cloudflare Access를 거치지 않습니다. 그래서 편지가 안전한 정도는 **주인 계정에 연결된 카카오·구글 계정이 안전한 정도**와 같습니다. 두 계정에 2단계 인증을 켜 두고, 같이 쓰는 컴퓨터에서는 다 본 뒤 `/account`에서 로그아웃합니다(모든 기기에서 함께 로그아웃됩니다).
  - 1시간 규칙이 막는 것은 **이 사이트의 로그인만 남아 있는 경우**(빼낸 세션 쿠키, 카카오·구글에서는 로그아웃했지만 사이트 로그인이 남은 브라우저)입니다. 그 브라우저에 카카오·구글 로그인까지 남아 있으면 다시 로그인이 비밀번호 없이 끝나므로 편지가 열립니다. 같이 쓰는 컴퓨터에서는 **카카오·구글에서도 로그아웃**합니다. 그 계정이 남의 손에 들어간 것 같으면 `OWNER_INBOX_ENABLED`를 `false`로 바꿉니다.
- **방명록·편지에 쓸 수 있는 글자:** 이모지, 이모티콘(기호를 겹쳐 쓴 `(´•̥̥̥ω•̥̥̥)` 같은 것 포함), 보통 기호(♡ ★ ~ ^^), 지역 깃발 이모지는 모두 됩니다. 인스타그램·메신저·웹페이지에서 복사한 글에 섞여 오는 눈에 보이지 않는 글자(폭 없는 공백, 글자 방향 표시, 빈칸처럼 보이는 채움 문자)는 거절하지 않고 **걸러 낸 뒤 저장**합니다. 거절하는 것은 글자 하나에 기호를 7개 넘게 쌓은 장식 글자와 제어 문자("받을 수 없는 글자가 들어 있어요"), 300자를 넘거나 내용이 없는 글("글자 수" 문구), 15줄을 넘는 방명록 글입니다. 닉네임은 예전대로 보이지 않는 글자가 하나라도 있으면 거절합니다(이름을 조용히 바꾸지 않습니다).
- **카카오에서 연결을 끊은 사람:** 사용자가 카카오계정의 "연결된 서비스 관리"에서 이 사이트를 끊거나 카카오계정을 지우면, 카카오가 서명한 알림을 `/api/webhooks/kakao`로 보냅니다. 카카오로 처음 가입한 계정은 글·편지·세션까지 통째로 지우고, 카카오를 나중에 덧붙인 계정은 카카오 로그인만 떼고 모든 기기에서 로그아웃시킵니다. 이 알림은 차단 스위치와 상관없이 처리합니다(지워 달라는 요청이기 때문입니다). 알림보다 나중에 같은 카카오 로그인으로 다시 들어온 사람은 다시 연결한 것으로 보고 지우지 않습니다. 카카오의 서명은 맞지만 아무것도 지우지 않은 알림은 `webhook_skipped`(`detail`에 이유: 대상을 읽을 수 없음 `subject`, 그런 로그인이 없음 `no_account`, 나중에 다시 로그인함 `stale`·`changed`, 이미 처리함 `repeat`, 이벤트 목록이 없음 `no_events`), 서명은 맞지만 발급 시각이 받아 주는 범위(하루) 밖인 토큰은 `webhook_expired`, 서명이 틀리거나 확인할 수 없는 요청은 `webhook_rejected`, 연결 해제가 아닌 다른 종류의 알림은 `webhook_event`로 기록됩니다.
- **무료 요금제의 한계:** Worker 호출은 하루 10만 번, D1 쓰기는 하루 10만 행입니다. 코드가 거부한 요청도 Worker 호출로는 세어지므로, 누군가 하루 종일 초당 1~2회씩 보내면 그날(UTC 자정까지) 방명록·편지·로그인이 멈출 수 있습니다. 소개 페이지는 Worker를 거치지 않아 계속 열립니다. 확실히 막으려면 Workers Paid(월 5달러)로 올립니다.
- **기록 보기:** Workers → `wonnyoi` → Logs. 로그인 실패, 권한 거부, 횟수 초과 같은 보안 사건은 `security_event`로 남습니다. 로그인 서비스가 거절한 로그인은 `login_failed`의 `detail`에 막힌 단계와 서비스가 준 코드가 남습니다(예: `kakao:provider:token:KOE010`은 카카오가 클라이언트 시크릿이 틀렸다고 답한 것). DB(`security_events` 표)에는 종류별로 1분 10건·하루 40건까지만 남기고(로그인 방식 연결·해제, 계정 삭제, 주인 지정은 항상 남김), IP는 해시로만 남고 90일 뒤 지워집니다.
- **모르는 로그인 방식이 연결됐을 때:** 로그아웃한 뒤 다시 로그인하고(연결·해제는 로그인 후 10분 안에만 됩니다) `/account`에서 연결 날짜를 보고 해제합니다. 해제하면 그 방식으로 로그인해 둔 기기가 모두 끊기고, 하루 동안은 새 방식을 연결할 수 없습니다. 처음 가입한 방식은 해제할 수 없습니다.
- **코드를 고쳐 다시 배포할 때:** `migrations/`에 새 파일이 있으면 `npm run db:remote`를 먼저 하고 바로 `npm run deploy`를 합니다. 그 사이 잠깐은 로그인·글쓰기가 실패할 수 있습니다.
- **백업:** `npx wrangler d1 export wonnyoi --remote --output backup.sql`. 편지 본문은 암호문으로 들어 있어 `LETTER_KEY`가 있어야 읽힙니다.
- **되돌리기:** `npx wrangler d1 time-travel restore wonnyoi --timestamp=<시각>`. 무료 요금제는 최근 7일까지입니다. 현재 내용을 덮어쓰니 먼저 백업합니다.
- **받은 편지 PDF:** `https://wonnyoi.com/admin` → **전체 편지 PDF로 내보내기** → 인쇄 창에서 "PDF로 저장".

## 고칠 때 지킬 것

- 모든 HTML `<head>`의 `Content-Security-Policy` 줄은 지우거나 고치지 않습니다.
- `innerHTML`처럼 HTML 글자를 그대로 넣는 코드는 동작하지 않습니다. `public/app/common.js`의 `el()`처럼 요소를 만들어 넣습니다.
- 외부 글꼴·이미지·스크립트 주소를 넣으면 브라우저가 막습니다. 예외는 글쓰기 화면의 Cloudflare Turnstile뿐입니다.
- SQL은 `prepare('고정 글자').bind(값)`으로만 씁니다. 값을 SQL 글자에 이어 붙이면 테스트(Q3)가 실패합니다.
- API에서 새 필드를 받을 때는 `readText`처럼 허용한 필드만 하나씩 읽습니다.
- 한국어·영어 문구는 `t-ko`와 `t-en` 두 군데를 함께 고칩니다.

## 보안 요약

| 영역 | 방법 |
|---|---|
| 화면 | 페이지마다 CSP(`default-src 'none'`), Trusted Types 강제, 글자는 `textContent`로만 표시 |
| 응답 헤더 | HSTS, `frame-ancestors 'none'`, `X-Frame-Options`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, COOP, CORP |
| 로그인 | 카카오·구글 OAuth(state + PKCE + nonce), 고정된 리다이렉트 주소, 이 사이트 안의 경로로만 이동. 진행 상태는 암호화한 쿠키에만 두어 로그인 전에는 DB에 쓰지 않음 |
| 세션 | `__Host-` 쿠키(HttpOnly, Secure, SameSite=Lax), DB에는 해시만, 로그인할 때마다 새로 발급, 계정당 5개까지 |
| 계정 | 다른 로그인 방식 연결은 로그인 후 10분 안에만, 연결 해제 가능(처음 방식 제외), 연결·해제 기록 |
| 카카오 연결 해제 알림 | 카카오의 공개키로 서명(RS256)·발급자·대상·종류(`secevent+jwt`)·발급 시각을 확인한 뒤에만 DB를 건드림. 어드민 키를 서버에 두지 않음. 브라우저가 보낸 요청은 거부. 모르는 키 번호·공개키 장애는 503으로 답해 카카오가 다시 보내게 함. 늦게 오거나 다시 온 알림은 돌아온 사람의 계정을 지우지 못함 |
| 사칭 | 닉네임 옆 계정 표식, 주인 글에만 배지, `#`와 주인·관리자 이름은 닉네임에 불가, 편지에는 보낼 때의 이름 저장 |
| CSRF | Origin·Sec-Fetch-Site 검사 + 세션에 묶인 토큰 헤더 + JSON 본문만 |
| 권한 | 모든 쓰기에서 로그인과 글 주인을 SQL 조건으로 확인, 글 ID는 128비트 난수 |
| 편지 | AES-256-GCM 암호화, 개봉일 전에는 관리자에게도 본문을 내보내지 않음 |
| 관리자 | Cloudflare Access + Worker가 토큰 서명·대상·만료·이메일을 직접 검증 |
| 남용 | Turnstile, IP·계정 기준 횟수 제한(로그인 전 요청은 DB를 쓰지 않고 메모리에서 계산), 가입·삭제 되풀이 제한, 본문 16KB·줄 수 제한 |
| 화면 동작 | 삭제는 누르지 않고 2~3초 기다린 뒤 다시 눌러야 실행(더블클릭·연타 방지), 계정 삭제는 닉네임 입력 + 로그인 후 10분 안, 뒤로 가기·다른 탭에 이전 사람의 화면이 남지 않음 |
| 다른 사이트발 요청 | 다른 사이트가 방문자의 브라우저로 보낸 API 요청은 세지 않고 거부(방문자의 횟수 한도를 대신 채워 잠그는 것 방지) |
| DNS | DNSSEC(응답 위조 방지), CAA(인증서 발급 기관 제한), SPF `-all`·DMARC `reject`·빈 DKIM(이 도메인 이름으로 메일 사칭 방지) |

직접 해 본 공격과 결과는 [docs/ATTACKS.md](docs/ATTACKS.md)에 있습니다.

보안 문제 제보: `/.well-known/security.txt`
