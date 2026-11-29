// 서버가 돌려주는 짧은 오류 코드를 화면 문구로 바꿉니다. { ko, en }
export const ERROR_MESSAGES = {
  unauthorized: { ko: '로그인이 필요해요.', en: 'Please sign in first.' },
  forbidden: { ko: '요청이 거부됐어요. 페이지를 새로 고친 뒤 다시 시도해 주세요.', en: 'Request refused. Reload the page and try again.' },
  not_found: { ko: '찾을 수 없어요. 이미 지워졌을 수 있어요.', en: 'Not found. It may have been removed.' },
  invalid: { ko: '입력한 내용을 확인해 주세요. 글자 수나 날짜가 맞지 않아요.', en: 'Please check your input. The length or date is not valid.' },
  too_large: { ko: '내용이 너무 길어요.', en: 'That is too long.' },
  unsupported: { ko: '보낼 수 없는 형식이에요.', en: 'Unsupported format.' },
  rate_limited: { ko: '너무 자주 시도했어요. 잠시 뒤에 다시 해 주세요.', en: 'Too many attempts. Please try again later.' },
  bot_check: { ko: '자동 입력 방지 확인에 실패했어요. 다시 확인해 주세요.', en: 'The bot check failed. Please try it again.' },
  closed: { ko: '지금은 글쓰기를 잠시 닫아 뒀어요.', en: 'Writing is closed for now.' },
  sealed: { ko: '아직 개봉일이 되지 않은 편지예요.', en: 'This letter is sealed until its open date.' },
  server: { ko: '문제가 생겼어요. 잠시 뒤에 다시 시도해 주세요.', en: 'Something went wrong. Please try again later.' },
  network: { ko: '연결에 실패했어요. 인터넷을 확인해 주세요.', en: 'Connection failed. Check your network.' },
};

// 로그인 실패 사유 (/login?error=…)
export const LOGIN_ERRORS = {
  cancelled: { ko: '로그인을 취소했어요.', en: 'Sign-in was cancelled.' },
  state: { ko: '로그인 시간이 지났어요. 다시 시도해 주세요.', en: 'The sign-in attempt expired. Please try again.' },
  provider: { ko: '로그인 서비스에서 확인하지 못했어요. 다시 시도해 주세요.', en: 'The sign-in service could not confirm you. Please try again.' },
  code: { ko: '로그인에 실패했어요. 다시 시도해 주세요.', en: 'Sign-in failed. Please try again.' },
  closed: { ko: '지금은 새로 가입할 수 없어요.', en: 'New sign-ups are closed for now.' },
  link: { ko: '계정 연결에 실패했어요. 로그인한 뒤 다시 시도해 주세요.', en: 'Linking failed. Sign in and try again.' },
  linked_elsewhere: { ko: '이미 다른 계정에 연결된 로그인이에요.', en: 'That sign-in is already linked to another account.' },
};
