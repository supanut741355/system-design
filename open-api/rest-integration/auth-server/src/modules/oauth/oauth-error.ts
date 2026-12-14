// OAuth endpoints answer in the RFC 6749 §5.2 shape, NOT problem+json:
//   { "error": "invalid_client", "error_description": "..." }
// because OAuth client libraries look for `error`. token.route.ts has its own
// error middleware that renders these.
export type OAuthErrorCode =
  | 'invalid_request'
  | 'invalid_client'
  | 'unsupported_grant_type'
  | 'invalid_scope'
  | 'rate_limited'; // not in RFC 6749 (it defines no 429); sent with Retry-After

export class OAuthError extends Error {
  readonly status: number;
  readonly error: OAuthErrorCode;
  readonly headers: Record<string, string>;

  constructor(status: number, error: OAuthErrorCode, description: string, headers: Record<string, string> = {}) {
    super(description);
    this.name = 'OAuthError';
    this.status = status;
    this.error = error;
    this.headers = headers;
  }

  toJSON() {
    return { error: this.error, error_description: this.message };
  }
}

/** The ONE answer for every client-authentication failure (no enumeration). */
export function invalidClient(): OAuthError {
  return new OAuthError(401, 'invalid_client', 'Client authentication failed', {
    // RFC 6749 §5.2: required when the client used the Authorization header;
    // sent every time so the responses are identical whatever went wrong.
    'WWW-Authenticate': 'Basic realm="oauth", charset="UTF-8"',
  });
}
