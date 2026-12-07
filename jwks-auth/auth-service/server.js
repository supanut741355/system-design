import express from 'express'
import crypto from 'node:crypto';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';

const PORT = process.env.PORT || 3000;
const ISSUER = process.env.ISSUER || `http://localhost:${PORT}`;
const AUDIENCE = 'order-service';
const ALG = 'RS256';
const TOKEN_TTL = '15m';

const USERS = {
  alice: { password: 'alice123', scopes: ['orders:read', 'orders:write'] },
  bob: { password: 'bob123', scopes: ['orders:read', 'orders:write'] },
};

const keys = []

const createKey = async () => {
  const {publicKey, privateKey} = await generateKeyPair(ALG);
  const kid = crypto.randomUUID();
  const publicJwk = {...(await exportJWK(publicKey)), kid, alg: ALG, use: 'sig'};
  return {kid, privateKey, publicJwk, createdAt: new Date().toISOString()};
}

const rotateKey = async () => {
  const key = await createKey();
  keys.unshift(key)
  if (keys.length > 2) {
    keys.pop()
  }
  console.log(`[auth] active kid = ${key.kid}`);
  return key
}


const app = express();
app.use(express.json()); 

app.get('/.well-known/jwks.json', (req, res) => {
  res.set('Cache-control', 'public, max-age=300');
  res.json({keys: keys.map(k => k.publicJwk)});
})

//OIDC style
app.get('/.well-known/openid-configuration', (req, res) => {
  res.json({
    issuer: ISSUER,
    jwks_uri: `${ISSUER}/.well-known/jwks.json`,
  })
})

app.post('/login', async (req, res) => {
  const { username, password } = req.body || {};
  const user = USERS[username];
  if (!user || user.password !== password) {
    return res.status(401).json({ error: 'invalid_credentials' });
  }

  
  const active = keys[0];
  const token = await new SignJWT({ scope: user.scopes.join(' ') })
    .setProtectedHeader({ alg: ALG, kid: active.kid, typ: 'JWT' })
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setSubject(username)
    .setIssuedAt()
    .setExpirationTime('15m')
    .setJti(crypto.randomUUID())
    .sign(active.privateKey);
  console.log("🚀 ~ token:", token)

  res.json({ access_token: token, token_type: 'Bearer', expires_in: 900 });
});

app.post('/admin/rotate-keys', async (req, res) => {
  const key = await rotateKey()
  res.json({ active_kid: key.kid, published_kids: keys.map((k) => k.kid) });
})

// create initial key
await rotateKey() 

app.get('/keys', (req, res) => {
  res.json(keys.map(k => ({ kid: k.kid, createdAt: k.createdAt })));
})

app.listen(PORT, () => {
  console.log('Auth server running on port 3000')
})