// 커밋 전 검사: git에 올라가는 파일에 비밀값이나 비밀값 파일이 섞여 있지 않은지 확인합니다.
// 사용: npm run check:secrets
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const files = execFileSync('git', ['ls-files', '--cached', '--others', '--exclude-standard'], { encoding: 'utf8' })
  .split('\n')
  .filter(Boolean);

const FORBIDDEN_FILES = /(^|\/)(\.env(\..*)?|\.dev\.vars(\..*)?|.*\.pem|.*\.p12|.*\.key)$/i;
const PATTERNS = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, '개인키'],
  [/\bAIza[0-9A-Za-z_-]{35}\b/, 'Google API 키'],
  [/\bGOCSPX-[0-9A-Za-z_-]{20,}\b/, 'Google OAuth 시크릿'],
  [/\b(SESSION_SECRET|LETTER_KEY|KAKAO_CLIENT_SECRET|GOOGLE_CLIENT_SECRET|TURNSTILE_SECRET|KAKAO_ADMIN_KEY)["']?\s*[=:]\s*["']?[A-Za-z0-9_\-+/=]{16,}/, '비밀값 대입'],
  // Turnstile 시크릿은 35자입니다. 24자인 사이트 키(공개값, wrangler.jsonc에 둠)는 걸리지 않게 길이로 구분합니다.
  [/\b0x4[A-Za-z0-9_-]{28,}\b/, 'Turnstile 시크릿'],
];

const problems = [];
for (const file of files) {
  if (FORBIDDEN_FILES.test(file) && !file.endsWith('.example')) {
    problems.push(`${file}: 비밀값 파일은 올리면 안 됩니다`);
    continue;
  }
  if (/\.(png|jpg|jpeg|gif|ico|woff2?)$/i.test(file) || file === 'package-lock.json') continue;
  let text;
  try {
    text = readFileSync(file, 'utf8');
  } catch {
    continue;
  }
  for (const [pattern, label] of PATTERNS) {
    // 이 검사 파일 자신과 테스트의 가짜 값은 건너뜁니다.
    if (file === 'tests/check-secrets.mjs') continue;
    if (pattern.test(text)) problems.push(`${file}: ${label}로 보이는 값이 있습니다`);
  }
}

if (problems.length > 0) {
  console.error(problems.join('\n'));
  process.exit(1);
}
console.log(`비밀값 검사 통과 (${files.length}개 파일)`);
