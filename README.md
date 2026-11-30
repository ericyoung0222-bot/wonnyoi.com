# wonnyoi.com

신원영(Shin Wonyoung)의 소개 페이지 + 방명록 + 군대 편지함입니다. https://wonnyoi.com/

Cloudflare Workers(코드) + Static Assets(화면 파일) + D1(DB)로 동작합니다. 프레임워크와 빌드 단계가 없습니다.

## 폴더

| 위치 | 내용 |
|---|---|
| `public/` | 화면 파일. Cloudflare가 그대로 내보냅니다 |
| `public/index.html`, `main.js`, `projects.js` | 소개 페이지. **프로젝트 카드는 `projects.js`만 고치면 추가됩니다** |
| `public/guestbook.html`, `letter.html`, `login.html`, `account.html` | 방명록, 편지 쓰기, 로그인, 계정 |
| `public/admin/index.html` | 관리자 화면 (Cloudflare Access 뒤) |
| `public/app/` | 위 화면들의 스크립트 |
| `public/_headers` | 화면 파일에 붙는 보안 헤더 |
| `src/` | Worker 코드. `/api/*`와 `/admin`만 처리합니다 |
| `migrations/` | DB 스키마 |
| `tests/` | 모의 공격 테스트 |
| `wrangler.jsonc` | Cloudflare 설정 (비밀값 없음) |

## 로컬에서 실행

Node 22.12 이상이 필요합니다.

```
npm install
npm run db:local
npm run dev
```

`http://localhost:8787`에서 열립니다. 로컬 설정은 `.dev.vars`(git에 올라가지 않음)에 있고, 모의 로그인 서버 주소와 Turnstile 테스트 키가 들어 있습니다. `.dev.vars`가 없으면 `.dev.vars.example`을 복사해 값을 채웁니다.

## 테스트

`npm run dev`가 떠 있는 상태에서 실행합니다.

| 명령 | 내용 |
|---|---|
| `node tests/api-attack.mjs` | API 공격 104가지. 모의 카카오·구글·Turnstile·Access 서버를 스스로 띄웁니다 |
| `node tests/browser-attack.mjs` | 실제 브라우저(Edge)로 로그인·글쓰기·편지·관리자 화면을 눌러 보며 저장형 XSS 확인 |
| `node tests/home-attack.cjs` | 소개 페이지에 대한 주입·프레임 공격 |
| `npm test` | 위 셋을 차례로 |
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

### 2. 구글 로그인 앱

1. https://console.cloud.google.com → 프로젝트 선택(또는 새로 만들기) → **Google Auth Platform**
2. **Branding**: 앱 이름, 지원 이메일, 승인된 도메인에 `wonnyoi.com`
3. **Audience**: 사용자 유형 **외부**, 준비되면 **앱 게시**
4. **Clients** → **Create client** → 유형 **웹 애플리케이션** → 승인된 리디렉션 URI에 `https://wonnyoi.com/api/auth/google/callback`
5. 만들어진 클라이언트 ID가 `GOOGLE_CLIENT_ID`, 시크릿이 `GOOGLE_CLIENT_SECRET`입니다. **시크릿은 만들 때 한 번만 보입니다**

### 3. Cloudflare

1. 터미널에서 로그인: `npx wrangler login`
2. DB 만들기: `npx wrangler d1 create wonnyoi` → 출력된 `database_id`를 `wrangler.jsonc`에 넣습니다 (비밀값 아님)
3. 스키마 적용: `npm run db:remote`
4. **Turnstile**: Cloudflare 대시보드 → **Turnstile** → **Add widget** → 호스트 이름 `wonnyoi.com`, 모드 Managed. Site Key가 `TURNSTILE_SITE_KEY`, Secret Key가 `TURNSTILE_SECRET`입니다
5. **Access**: **Zero Trust** → **Integrations > Identity providers**에 **One-time PIN** 추가 → **Access controls > Applications > Create new application > Self-hosted**
   - 공개 호스트 이름 두 개: 도메인 `wonnyoi.com` + 경로 `admin`, 도메인 `wonnyoi.com` + 경로 `api/admin`
   - 정책: **Allow**, Include **Emails** = 내 이메일 하나
   - 만든 뒤 보이는 **Application Audience (AUD) Tag**가 `ACCESS_AUD`, 팀 주소 `https://<팀이름>.cloudflareaccess.com`이 `ACCESS_TEAM_DOMAIN`(끝에 `/` 없이)

### 4. 설정값 넣기

비밀이 아닌 값은 `wrangler.jsonc`의 `vars`에 넣습니다: `KAKAO_CLIENT_ID`, `GOOGLE_CLIENT_ID`, `TURNSTILE_SITE_KEY`, `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, `ADMIN_EMAIL`.

비밀값은 하나씩 아래 명령을 실행하고, 물어볼 때 값을 붙여 넣습니다.

```
npx wrangler secret put SESSION_SECRET
npx wrangler secret put LETTER_KEY
npx wrangler secret put KAKAO_CLIENT_SECRET
npx wrangler secret put GOOGLE_CLIENT_SECRET
npx wrangler secret put TURNSTILE_SECRET
```

`SESSION_SECRET`과 `LETTER_KEY`는 직접 만드는 무작위 값입니다. 아래 명령이 32바이트 값을 하나 출력합니다. 두 번 실행해 서로 다른 값을 씁니다.

```
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
```

**`LETTER_KEY`는 비밀번호 관리자에 꼭 보관하세요.** 이 값을 잃으면 받은 편지를 다시는 읽을 수 없습니다.

### 5. 배포와 주소 전환

1. `npm run deploy` → `wonnyoi.<계정>.workers.dev` 주소에서 먼저 확인
2. Cloudflare DNS에서 `wonnyoi.com`의 기존 CNAME 레코드(`ericyoung0222-bot.github.io`) 삭제
3. `wrangler.jsonc`에 `"routes": [{ "pattern": "wonnyoi.com", "custom_domain": true }]` 추가 후 다시 `npm run deploy`
4. GitHub 저장소 Settings → Pages에서 Pages 끄기
5. `npm run test:live`로 확인

2~3번 사이 몇 분 동안은 사이트가 열리지 않습니다.

## 운영

- **글쓰기 긴급 차단:** Cloudflare 대시보드 → Workers → `wonnyoi` → Settings → Variables에서 `WRITES_ENABLED`(새 글·편지)나 `SIGNUPS_ENABLED`(새 가입)를 `false`로 바꿉니다. 복무 중에도 휴대폰으로 바꿀 수 있습니다.
- **기록 보기:** Workers → `wonnyoi` → Logs. 로그인 실패, 권한 거부, 횟수 초과 같은 보안 사건은 `security_event`로 남습니다. IP는 해시로만 남고 90일 뒤 지워집니다.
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
| 로그인 | 카카오·구글 OAuth(state + PKCE + nonce), 고정된 리다이렉트 주소, 이 사이트 안의 경로로만 이동 |
| 세션 | `__Host-` 쿠키(HttpOnly, Secure, SameSite=Lax), DB에는 해시만, 로그인할 때마다 새로 발급 |
| CSRF | Origin·Sec-Fetch-Site 검사 + 세션에 묶인 토큰 헤더 + JSON 본문만 |
| 권한 | 모든 쓰기에서 로그인과 글 주인을 SQL 조건으로 확인, 글 ID는 128비트 난수 |
| 편지 | AES-256-GCM 암호화, 개봉일 전에는 관리자에게도 본문을 내보내지 않음 |
| 관리자 | Cloudflare Access + Worker가 토큰 서명·대상·만료·이메일을 직접 검증 |
| 남용 | Turnstile, IP·계정 기준 횟수 제한, 본문 16KB 제한 |

보안 문제 제보: `/.well-known/security.txt`
