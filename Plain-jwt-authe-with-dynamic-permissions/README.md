Example Plain JWT authentication

Plain JWT authentication -> use same secret key to **Sign** and **Verify** JWT 

### Flow:
1. Initial State: admin_user logs in and gets a JWT. They can GET /posts (read:posts), but get 403 Forbidden if they try DELETE /posts/1 because delete:posts isn't in rolePermissionsDB.admin yet.
2. Owner Updates Permissions: owner_user logs in and sends a PUT /permissions/admin request with body { "permissions": ["read:posts", "delete:posts"] }
3. Instant Effect: Without admin_user needing to log out or get a new JWT, their next DELETE /posts/1 request immediately succeeds because authorizePermission checks rolePermissionsDB live.


# This Plain JWT + Live Database Permission Lookup design 
### solves the problem of dynamically updating Admin permissions immediately, but it introduces several architectural and security limitations:

## Limitation:
1. Loss of "Statelessness" (Database Bottleneck)
- The issue: The main advantage of a Plain JWT is verifying users without touching a database. By checking rolePermissionsDB inside authorizePermission on every request, your API must query the database (or cache) for every single protected API call.

- The impact: Under heavy traffic, this creates database latency and load—essentially making it behave like traditional session-based authentication, just with a larger JWT header.

2. No Immediate User Ban or Forced Logout
- The issue: Because you are still using a Plain JWT without a Refresh Token or token blacklist, you can change an Admin's permissions, but you cannot revoke their login session until the JWT expires (1h).

- The impact: Even if the Owner strips all permissions from admin, the Admin's token is still valid for authentication, and any endpoint that only uses authenticateToken (without authorizePermission) remains accessible. Also, if an Admin's token is stolen, you cannot invalidate it.


3. Role-Wide Changes Affect Every Admin Simultaneously (เปลี่ยนทุก admin ในทีเดียว, ไม่สามารถ finegrant per admin ได้)
- The issue: Permissions are mapped to the admin role (rolePermissionsDB.admin) rather than individual user IDs.
- The impact: If you have 5 different Admin users, the Owner cannot grant delete:posts to just one trusted Admin—editing the admin role immediately changes permissions for all Admins at once.

4. Stale Frontend UI State
- The issue: While the backend immediately blocks unauthorized actions with 403 Forbidden, the Admin's frontend (web/mobile app) doesn't know their permissions changed in real time.

- The impact: The Admin will still see buttons (like a "Delete Post" button) on their screen until they refresh the page or hit an endpoint that returns a 403 error, leading to a jarring user experience.

5. In-Memory State Fails Across Multiple Servers
- The issue: In the example code, rolePermissionsDB is stored in server memory (a local JavaScript object).

- The impact: If you scale your backend to run on 2 or more servers (horizontal scaling/load balancing), updating permissions on Server A will not update Server B unless you move rolePermissionsDB into a shared external database or Redis.


### How to Mitigate These Issues
- Add Redis: Store rolePermissionsDB in Redis so live lookups take <1ms instead of hitting your primary SQL/NoSQL database.

- Return a GET /me/permissions endpoint: Have the frontend call this endpoint on page load or window focus so the UI hides/shows buttons accurately when the Owner makes changes.




# If this design implement more with Refresh token
## What Refresh Tokens DO Solve
Its will directly solve the security and performance limitations:
1. Eliminates Database Lookups on Every Request (Solves Limitation #1)
- How: Instead of querying the database on every API call, you put the permissions back inside a short-lived Access Token (e.g., 5–15 minutes) and remove the live DB lookup from authorizePermission
- Result: Normal API requests are 100% stateless and fast again. Your server only hits the database once every 5–15 minutes when /refresh is called to issue a new Access Token with updated permissions.

2. Enables Forced Logout & User Bans (Solves Limitation #2)
- How: If the Owner wants to fire or ban an Admin, you delete that Admin's Refresh Token from your database.
- Result: Even though the Admin can still use their current Access Token for a few minutes until it expires, they are permanently locked out as soon as it does.

## What Refresh Tokens DO NOT Solve (and Trade-offs)
1. Permission Changes Are Delayed (The Trade-off) -> no near realtime
- The catch: If you stop checking the database on every request and put permissions inside the Access Token, an Admin keeps their old permissions until their current Access Token expires (e.g., up to 5–15 minutes).

- Workaround: Keep Access Token lifetime very short (e.g., 2–5 minutes) if you need near-instant permission updates without hitting the database on every request.
(ลดเวลาการ expire ให้น้อยลงไปอีก)


2. Per-Admin Permissions & Multi-Server Scaling (Limitations #3 & #5)
- Refresh tokens alone don't fix role-wide mapping or in-memory variables. You still need to store permissions per userId in a shared database (PostgreSQL, MongoDB, or Redis) rather than a local JavaScript variable.

3. Stale Frontend UI (Limitation #4)
-  The Admin's screen still won't update automatically when the Owner changes permissions unless the frontend re-fetches user permissions after a token refresh or on page focus.


# Which Setup Should You Pick?


1. Priority: Instant permission revocation (0-second delay):
- Best Architecture: JWT + Refresh Token + Redis Permission Cache
- Reason: Access Token stays short-lived for logout control; Redis caches live permissions so DB load stays near zero.

2. Simplicity & High Performance (5-min delay is okay):
- JWT + Refresh Token (Permissions inside Access Token)
- Zero DB lookups on normal requests; permissions update automatically every 5 minutes on refresh.





Plays:
```
npm run start:auth

npm run start:order
```


ไม่สามารถแก้ไข token เก่าได้