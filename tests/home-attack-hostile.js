// 모의 공격용 악성 프로젝트 데이터. root-attack.js가 projects.js 대신 끼워 넣습니다.
export const projects = [
  {
    name: '<img src=x onerror="window.__pwn=1">',
    status: { ko: '<script>window.__pwn=2</scr' + 'ipt>', en: 'x' },
    summary: { ko: '"><svg onload=window.__pwn=3>', en: 'x' },
    points: [
      { ko: '<iframe src="javascript:window.__pwn=4"></iframe>', en: 'x' },
      null,
      42,
      {
        ko: {
          toString() {
            window.__pwn = 11;
            return '<u>';
          },
        },
        en: 'e',
      },
    ],
    art: '</pre><script>window.__pwn=5</scr' + 'ipt>',
    tags: ['<b>bold</b>', { ko: '<i>', en: '<i>' }, null],
    links: [
      { label: 'js', url: 'javascript:window.__pwn=6' },
      { label: 'data', url: 'data:text/html,<script>parent.__pwn=7</scr' + 'ipt>' },
      { label: 'http', url: 'http://evil.example/' },
      { label: 'case', url: ' JaVaScRiPt:window.__pwn=8' },
      { label: 'vb', url: 'vbscript:x' },
      { label: 'blob', url: 'blob:https://wonnyoi.com/x' },
      {
        label: {
          toString() {
            window.__pwn = 12;
            return 'x';
          },
        },
        url: {
          toString() {
            return 'javascript:window.__pwn=13';
          },
        },
      },
      null,
      7,
      'str',
      { label: '<b>ok</b>', url: 'https://example.com/' },
    ],
  },
  null,
  'string',
  5,
  { name: { ko: '정상', en: 'fine' } },
];
