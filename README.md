# wonnyoi.com

신원영(Shin Wonyoung)의 소개 페이지입니다. https://wonnyoi.com/

## 파일

| 파일 | 역할 |
|---|---|
| `index.html` | 페이지 내용 (한국어·영어가 함께 들어 있음) |
| `style.css` | 모양 (밝게·어둡게 자동 전환) |
| `main.js` | 언어 전환, 프로젝트 카드, 입대일 표시, 스크롤 페이드인 |
| `projects.js` | 프로젝트 카드 목록. **카드를 추가하려면 이 파일만 고치면 됩니다** |
| `og.png` | 링크를 공유할 때 보이는 그림 (1200x630) |
| `favicon.svg` | 브라우저 탭 아이콘 |
| `.well-known/security.txt` | 보안 문제 제보 창구 |

## 고칠 때

- `main` 브랜치에 push하면 1~2분 뒤 사이트에 반영됩니다(GitHub Pages).
- 글자를 고칠 때는 `t-ko`(한국어)와 `t-en`(영어) 두 군데를 함께 고치세요.
- `<head>`의 `Content-Security-Policy` 줄은 지우거나 고치지 마세요.
- 외부 글꼴·이미지·스크립트 주소를 넣으면 브라우저가 막습니다. 파일을 이 저장소에 넣어서 쓰세요.
- `innerHTML`처럼 HTML 글자를 그대로 넣는 코드는 동작하지 않습니다. `main.js`의 `el()`처럼 요소를 만들어 넣으세요.

## 보안

- 본문 CSP: 이 사이트의 파일만 실행·표시(`default-src 'none'`), Trusted Types 강제, 인라인 스크립트·스타일 금지
- 응답 헤더(Cloudflare): HSTS, `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, COOP, CORP
- 프로젝트 링크는 `https://` 주소만 표시
- 다른 사이트의 프레임 안에서는 표시하지 않음
