// 프로젝트 카드 목록. 카드를 추가하려면 아래 배열에 항목을 하나 더 넣으면 됩니다.
//
// - name, status, summary, points, tags 의 글자는 { ko: '한국어', en: 'English' } 로 적습니다.
//   두 언어가 같으면 그냥 '글자' 로 적어도 됩니다.
// - links 의 url 은 https:// 로 시작해야 표시됩니다.
// - art 는 카드 안에 보이는 장식용 글자 그림입니다. 없어도 됩니다.

export const projects = [
  {
    name: 'gtab',
    status: { ko: '완료 · 개인 프로젝트', en: 'Finished · Personal project' },
    summary: { ko: '기타 타브 자동 채보', en: 'Automatic guitar tab transcription' },
    points: [
      {
        ko: '밴드 음원에서 리드·리듬 기타를 분리해, 벤딩·슬라이드까지 표기된 타브 악보로 자동 채보해요.',
        en: 'Separates lead and rhythm guitar from a full band recording and writes them out as tab, down to bends and slides.',
      },
      {
        ko: '딥러닝 모델을 직접 학습시켰고, 원격 GPU를 활용했어요.',
        en: 'I trained the deep learning models myself on remote GPUs.',
      },
    ],
    art: ['e|--------------------|', 'B|--8b10r8-----5/7----|', 'G|-----------7--------|'].join('\n'),
    tags: [
      { ko: '딥러닝', en: 'Deep learning' },
      { ko: '음원 분리', en: 'Source separation' },
      { ko: '원격 GPU', en: 'Remote GPU' },
    ],
    links: [],
  },
  {
    name: { ko: '곡찾기', en: 'Gokchatgi' },
    status: { ko: '운영 중 · 팀 프로젝트', en: 'Live · Team project' },
    summary: { ko: '음악 추천·플레이리스트 사이트', en: 'Music recommendation and playlist site' },
    points: [
      {
        ko: '좋아하는 곡 3~5개를 고르면 비슷한 곡을 추천하고, 플레이리스트로 저장할 수 있어요. 개발 총괄을 맡았어요.',
        en: 'Pick three to five songs you like and it recommends similar ones you can save as playlists. I led development.',
      },
      {
        ko: 'CSP, Trusted Types, SRI 같은 보안 설정을 직접 적용했어요.',
        en: 'I set up its security myself: CSP, Trusted Types, SRI and more.',
      },
    ],
    tags: ['HTML · CSS · JS', 'Firebase', 'Last.fm API'],
    links: [
      { label: { ko: '사이트', en: 'Site' }, url: 'https://music.wonnyoi.com/' },
      { label: 'GitHub', url: 'https://github.com/ericyoung0222-bot/music-recommend' },
    ],
  },
];
