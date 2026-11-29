// API가 돌려주는 오류. 바깥에는 짧은 코드만 나가고, 자세한 내용은 로그로만 남깁니다.
export class HttpError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

export const unauthorized = () => new HttpError(401, 'unauthorized');
export const forbidden = () => new HttpError(403, 'forbidden');
export const notFound = () => new HttpError(404, 'not_found');
export const invalid = () => new HttpError(400, 'invalid');
export const tooLarge = () => new HttpError(413, 'too_large');
export const unsupported = () => new HttpError(415, 'unsupported');
export const rateLimited = () => new HttpError(429, 'rate_limited');
export const closed = () => new HttpError(503, 'closed');
