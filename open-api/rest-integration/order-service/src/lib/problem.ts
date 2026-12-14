// HttpProblem: an error that becomes an RFC 9457 "problem details" response
// (same shape as auth-server), plus optional response headers, because
// order-service's 401/403 must carry WWW-Authenticate (RFC 6750 §3).
//
//   throw new HttpProblem(401, 'token_expired', 'The access token expired', {}, {
//     'WWW-Authenticate': 'Bearer realm="order-service", error="invalid_token", ...',
//   })
import { STATUS_CODES } from 'node:http';

export class HttpProblem extends Error {
  readonly status: number;
  readonly code: string;
  readonly detail: string | undefined;
  readonly extra: Record<string, unknown>;
  readonly headers: Record<string, string>;

  constructor(
    status: number,
    code: string,
    detail?: string,
    extra: Record<string, unknown> = {},
    headers: Record<string, string> = {},
  ) {
    super(detail ?? code);
    this.name = 'HttpProblem';
    this.status = status;
    this.code = code;
    this.detail = detail;
    this.extra = extra;
    this.headers = headers;
  }

  toJSON() {
    return {
      type: 'about:blank',
      title: STATUS_CODES[this.status] ?? 'Error',
      status: this.status,
      code: this.code,
      ...(this.detail !== undefined && { detail: this.detail }),
      ...this.extra,
    };
  }
}
