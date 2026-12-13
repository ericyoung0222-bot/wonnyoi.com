// 서버가 돌려주는 짧은 오류 코드를 화면 문구로 바꿉니다. { ko, en }
export const ERROR_MESSAGES = {
  unauthorized: { ko: '로그인이 필요해요.', en: 'Please sign in first.' },
  forbidden: { ko: '요청이 거부됐어요. 페이지를 새로 고친 뒤 다시 시도해 주세요.', en: 'Request refused. Reload the page and try again.' },
  not_found: { ko: '찾을 수 없어요. 이미 지워졌을 수 있어요.', en: 'Not found. It may have been removed.' },
  invalid: { ko: '입력한 내용을 확인해 주세요. 글자 수나 날짜가 맞지 않아요.', en: 'Please check your input. The length or date is not valid.' },
  bad_chars: { ko: '받을 수 없는 글자가 들어 있어요. 글자 하나에 기호를 7개 넘게 겹쳐 쌓은 장식 글자나 깨진 글자예요. 그 부분을 지우고 다시 보내 주세요. 이모지, 이모티콘, 보통 기호는 쓸 수 있어요.', en: 'Your text has characters that cannot be accepted: decorated letters with more than six stacked marks, or broken characters. Please remove that part and send again. Emoji, emoticons and ordinary symbols are fine.' },
  too_large: { ko: '내용이 너무 길어요.', en: 'That is too long.' },
  unsupported: { ko: '보낼 수 없는 형식이에요.', en: 'Unsupported format.' },
  rate_limited: { ko: '너무 자주 시도했어요. 잠시 뒤에 다시 해 주세요.', en: 'Too many attempts. Please try again later.' },
  bot_check: { ko: '자동 입력 방지 확인에 실패했어요. 다시 확인해 주세요.', en: 'The bot check failed. Please try it again.' },
  closed: { ko: '지금은 글쓰기를 잠시 닫아 뒀어요.', en: 'Writing is closed for now.' },
  sealed: { ko: '아직 개봉일이 되지 않은 편지예요.', en: 'This letter is sealed until its open date.' },
  too_many_lines: { ko: '줄이 너무 많아요. 방명록은 15줄, 편지는 100줄까지 쓸 수 있어요.', en: 'Too many lines. Guestbook notes take up to 15 lines, letters up to 100.' },
  nickname: { ko: "쓸 수 없는 닉네임이에요. '#'이 들어가거나 사이트 주인·관리자로 보이는 이름은 쓸 수 없어요.", en: "That nickname is not allowed. It cannot contain '#' or look like the site owner or an admin." },
  relogin: { ko: '보안을 위해 로그인한 지 10분 안에만 할 수 있어요. 로그아웃한 뒤 다시 로그인하고 바로 해 주세요.', en: 'For safety this works only within 10 minutes of signing in. Sign out, sign in again, then do it right away.' },
  inbox_relogin: { ko: '받은 편지는 로그인한 지 1시간 안에만 볼 수 있어요. 다시 로그인해 주세요.', en: 'Letters can be read only within an hour of signing in. Please sign in again.' },
  first_identity: { ko: '처음 가입한 로그인 방식은 해제할 수 없어요.', en: 'The sign-in method you joined with cannot be removed.' },
  unreadable: { ko: '이 편지는 풀 수 없어요. 암호 키(LETTER_KEY)가 다르거나 저장된 내용이 바뀌었어요.', en: 'This letter cannot be decrypted. The key differs or the stored data changed.' },
  login_first: { ko: '먼저 이 브라우저에서 방명록에 로그인해 주세요.', en: 'Sign in to the guestbook in this browser first.' },
  server: { ko: '문제가 생겼어요. 잠시 뒤에 다시 시도해 주세요.', en: 'Something went wrong. Please try again later.' },
  network: { ko: '연결에 실패했어요. 인터넷을 확인해 주세요.', en: 'Connection failed. Check your network.' },
};

// 로그인 실패 사유 (/login?error=…)
export const LOGIN_ERRORS = {
  cancelled: { ko: '로그인을 취소했어요.', en: 'Sign-in was cancelled.' },
  state: { ko: '로그인 시간이 지났어요. 다시 시도해 주세요.', en: 'The sign-in attempt expired. Please try again.' },
  provider: { ko: '로그인 서비스에서 확인하지 못했어요. 다시 시도해 주세요.', en: 'The sign-in service could not confirm you. Please try again.' },
  code: { ko: '로그인에 실패했어요. 다시 시도해 주세요.', en: 'Sign-in failed. Please try again.' },
  closed: { ko: '지금은 로그인이나 새 가입을 잠시 닫아 뒀어요.', en: 'Sign-in or new sign-ups are closed for now.' },
  rate: { ko: '로그인을 너무 자주 시도했어요. 잠시 뒤에 다시 해 주세요.', en: 'Too many sign-in attempts. Please try again later.' },
  relogin: { ko: '다른 로그인 방식은 로그인한 지 10분 안에만 연결할 수 있어요. 로그아웃한 뒤 다시 로그인하고 바로 연결해 주세요.', en: 'You can link another sign-in method only within 10 minutes of signing in. Sign out, sign in again, then link it right away.' },
  link_wait: { ko: '로그인 방식을 해제한 뒤 하루 동안은 새로 연결할 수 없어요.', en: 'After unlinking a sign-in method you cannot link a new one for a day.' },
  link: { ko: '계정 연결에 실패했어요. 로그인한 뒤 다시 시도해 주세요.', en: 'Linking failed. Sign in and try again.' },
  linked_elsewhere: { ko: '이미 다른 계정에 연결된 로그인이에요.', en: 'That sign-in is already linked to another account.' },
};
