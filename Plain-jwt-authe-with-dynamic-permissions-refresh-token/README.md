Example Plain JWT authentication, dynamic permission (redis cache) + refresh token


Solves Your Previous Limitations
-  0-Second Permission Updates: Updating perms:role:admin in Redis takes effect on the Admin's very next request—even if they don't refresh their Access Token.
- Horizontally Scalable: Because both Refresh Tokens and Permissions live in Redis, you can run 10 Node.js instances behind a load balancer and they will all stay synchronized.
- Forced Logout Support: Calling POST /users/2/revoke deletes all Refresh Tokens for user 2 in Redis, preventing them from generating new Access Tokens.

---

Even though JWT + Refresh Token + Redis Permission Cache solves latency and dynamic permissions

This architecture still carries several important trade-offs and limitations.
1. Redis Becomes a Single Point of Failure
- The issue: Because authorizePermission checks Redis on every protected request and /refresh relies on Redis to validate sessions, if Redis crashes or disconnects, your entire API stops authorizing requests (resulting in 500 Internal Server Error).

- Mitigation: In production, you need Redis High Availability (Redis Sentinel or Redis Cluster) or fallback logic to query your primary database if Redis goes offline.

2. The 15-Minute "Revocation Window" Still Exists
The issue: When the Owner calls POST /users/:id/revoke to kick out an Admin, it deletes their Refresh Token in Redis—not their active Access Token.
(ลบ refresh token ไม่ใช่ access token)

The impact: If the Admin already has a valid Access Token, they can still use it for up to 15 minutes until it expires, unless you also maintain a blacklist:<accessToken> key in Redis (which adds another Redis lookup to authenticateToken).
(ถ้าจะปิดกั้น access token -> จะต้องใช้ท่า blacklist access token)

3. Operational & Infrastructure Overhead
- The issue: You are no longer running a simple stateless app. You now maintain three moving parts (API Server + Redis Cache + Primary Database) and must keep data synchronized between your Primary DB and Redis.
(จะไม่ใช่ simple app, แต่จะมี 3 moving path ที่จะต้องดูแล: Server, Redis, DB)

- The impact: If someone updates permissions directly in the Primary DB without updating/deleting the Redis key, Redis will serve stale permissions until the 1-hour cache TTL (EX: 3600) expires.
(ถ้าแก้ db ตรง จะกระทบกับของใน redis)

4. Performance Issue with redis.keys() on Revocation
-  The issue: In the /users/:id/revoke route, redis.keys('refresh:2:*') scans the entire Redis keyspace.
- The impact: Because Redis is single-threaded, running KEYS when you have hundreds of thousands of active users will freeze Redis for all users for several milliseconds. You must replace redis.keys() with redis.scanIterator() or store a Redis Set per user (user_sessions:<userId>).
(ตอน revoke ตัว refresh token มันจะวิ่งไปทุก key และลบ)



5. Role-Level vs. User-Level Granularity

- The issue: Caching by role (perms:role:admin) means all Admins share the exact same permissions.
- The impact: If your business later needs Admin A to have delete:posts while Admin B only has read:posts, you will have to refactor your cache keys to perms:user:<userId> and manage cache invalidation per user.
(ยังเป็นการแก้ permission ทั้ง group ของ role, ถ้าจะแก้ by คน จะต้องแก้ขา cache และ manage per user)