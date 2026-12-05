Example Plain JWT authentication with Refresh token

Plain JWT authentication -> use same secret key to **Sign** and **Verify** JWT 

### Flow:
1. Auth-server: take username, password and sign jwt with acces_secret_key, the result: sign 2 token 1. access_token, 2.refresh_token |  **refresh_token is saved in to DB or Redis ** and return access_token and refresh_token to client.
- Add route POST /refresh for issue new access_token: Pass body refreshToken, check in to DB / Redis and create new access_token
- Add route /logout for delete the refresh token that save in DB or Redis: Delete the refresh token from DB / Redis
2. Order-server: has authenticatemiddleware to verify the jwt from auth-server with the **same secret_key**.
3. Order-server: verify jwt token passed and allow to access the order resource.


### Practices:
- Separate secrets: Never use the same secret key for both tokens, or a Refresh Token could be used as an Access Token.

- Use frontend interceptors: Configure your HTTP client (like an Axios interceptor) to catch 401/403 errors, automatically call /refresh, update the Access Token, and retry the failed request seamlessly.


### Limitation: and Trade offs:
1. Delayed Revocation (The "Grace Period" Problem)
- The issue: Even after you delete a Refresh Token from your database on logout or a password change, the user's current Access Token remains valid until its expiration time.
- The impact: If an attacker steals an Access Token, or if an admin bans a user, that token can still access protected routes until it expires --> Degrade by • add a database/Redis blacklist check to every API call, which defeats the stateless benefit of JWTs.


2. Lose True "Statelessness"
- The issue: Plain JWTs require zero database lookups, which is their main selling point. Adding Refresh Tokens forces you to store, query, and delete tokens in a database or Redis.

- The impact: You now have to manage database state, handle expired token cleanup jobs, and deal with database latency during /refresh and /logout calls—making it very similar to traditional session-based auth. (back to old-fashion)


3. Larger Payload & Bandwidth Overhead (Moving path)
- The issue: A session ID is typically a tiny random string (e.g., 32 bytes). A JWT contains a header, JSON claims, and a cryptographic signature, making it much larger (often 500+ bytes to several KB).

- The impact: Because the Access Token is sent in the header of every single HTTP request, it increases network bandwidth usage (add moving path to check the DB or Redis), especially on mobile networks or high-traffic APIs.


4. Complex Frontend Race Conditions
- The issue: If a webpage fires 5 API requests simultaneously right as the Access Token expires, all 5 will fail with 401/403 at the same time.

- The impact: Without careful queue/lock logic in your frontend interceptor, the app will fire 5 simultaneous /refresh requests. If you use Refresh Token Rotation, the first request invalidates the token, causing the other 4 requests to fail and unexpectedly log the user out.

5. Stale User Data in the Token
- The issue: Claims inside the Access Token (like role: 'admin' or subscription: 'pro') are frozen at the moment the token is signed.
- The impact: If a user's permissions change in the database, their Access Token won't reflect the update until it expires and refreshes.

Plays:
```
npm run start:auth

npm run start:order
```