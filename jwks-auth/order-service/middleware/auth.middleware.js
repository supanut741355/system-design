import { createRemoteJWKSet, jwtVerify, errors } from 'jose'

const AUDIENCE = 'order-service';
const AUTH_ISSUER = process.env.AUTH_ISSUER || 'http://localhost:3000';
const JWKS_URL = process.env.JWKS_URL || `${AUTH_ISSUER}/.well-known/jwks.json`;



const JWKS = createRemoteJWKSet(new URL(JWKS_URL), {
  cacheMaxAge: 60*1000, // 10 minutes
  cooldownDuration: Number(process.env.JWKS_COOLDOWN_MS || 5000)
})

const requireAuth = (...requireScopes) => {
  return async (req, res, next) => {
    const header = req.headers.authorization || '';
    const [type, token] = header.split(' ');
    if (type !== 'Bearer' || !token) {
      return res.status(401).json({ error: 'missing_token' });
    }

    try {
      const { payload, protectedHeader } = await jwtVerify(token, JWKS, {
        issuer: AUTH_ISSUER,
        audience: AUDIENCE,
        algorithms: ['RS256'], // ล็อก algorithm กัน alg confusion / alg:none
        clockTolerance: 5,
      });
      console.log(`📌📌📌📌 ${protectedHeader}`);
      
      const scopes = payload.scope?.split(' ') || [];
      const missing = requireScopes.filter(scope => !scopes.includes(scope));
      if(missing.length) {
        return res.status(403).json({ message: 'Forbidden: Missing required scopes', missing });
      }

      req.user = {
        id: payload.sub,
        scopes,
        kid: protectedHeader.kid,
      }
      next()
    } catch (err) {
      const reasons =
      err instanceof errors.JWTExpired ? 'token_expired'
      : err instanceof errors.JWKSNoMatchingKey ? 'unknown_key'
      : err instanceof errors.JOSEAlgNotAllowed ? 'alg_not_allowed'
      : err instanceof errors.JWSSignatureVerificationFailed ? 'bad_signature'
      : err instanceof errors.JWTClaimValidationFailed ? `invalid_claim:${err.claim}`
      : 'invalid_token';
      console.warn(`[order] reject: ${reasons} (${err.code || err.message})`);
      return res.status(401).json({ error: reasons });
    }
  }
}

export default requireAuth