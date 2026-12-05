Example Plain JWT authentication

Plain JWT authentication -> use same secret key to **Sign** and **Verify** JWT 

### Flow:
1. Auth-server: take username, password and sign jwt with secret_key.
2. Order-server: has authenticatemiddleware to verify the jwt from auth-server with the **same secret_key**.
3. Order-server: verify jwt token passed and allow to access the order resource.

### Limitation:
- Use same secret key when sign and verify, if some service leak the secret its will effect others.
- The header and payload are only Base64URL-encoded, meaning anyone can decode and read them without the secret key.
- Cannot easily revoke a leaked token before it expires—keep access token lifetimes short.
- Plaintext transmission over HTTP exposes the token to interception


Plays:
```
npm run start:auth

npm run start:order
```