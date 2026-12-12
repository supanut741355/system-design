// HttpProblem: an error that becomes an RFC 9457 "problem details" response.
//
//   throw new HttpProblem(403, 'grant_exceeds_ceiling', 'You cannot grant orders:cancel in Beta', { team_id })
//
// becomes, with Content-Type: application/problem+json,
//
//   { "type": "about:blank", "title": "Forbidden", "status": 403,
//     "code": "grant_exceeds_ceiling", "detail": "You cannot grant ...", "team_id": "..." }
//
// `code` is for programs (stable, machine-readable); `detail` is for humans.
import { STATUS_CODES } from 'node:http';

export class HttpProblem extends Error {
  readonly status: number;
  readonly code: string;
  readonly detail: string | undefined;
  readonly extra: Record<string, unknown>;

  constructor(status: number, code: string, detail?: string, extra: Record<string, unknown> = {}) {
    super(detail ?? code);
    this.name = 'HttpProblem';
    this.status = status;
    this.code = code;
    this.detail = detail;
    this.extra = extra;
  }

  // Called by JSON.stringify / res.json()
  toJSON() {
    return {
      type: 'about:blank', // RFC 9457: "no extra docs, the status code says it all"
      title: STATUS_CODES[this.status] ?? 'Error',
      status: this.status,
      code: this.code,
      ...(this.detail !== undefined && { detail: this.detail }),
      ...this.extra,
    };
  }
}
