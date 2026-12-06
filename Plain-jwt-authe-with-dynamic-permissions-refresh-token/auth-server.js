const express = require('express');
const jwt = require('jsonwebtoken');
const {createClient} = require('redis');
const authenticationJWT = require('./middleware/authentication.middleware');
const { authorizePermission } = require('./middleware/authorization.middle.ware');

const app = express();
app.use(express.json());  

const secret_key = process.env.SECRET_KEY
const refresh_secret_key = process.env.REFRESH_SECRET_KEY

//Connect Redis
const redis = createClient({
  url: 'redis://localhost:6379'
});
redis.connect().then(() => {
  console.log('Connected to Redis');
}).catch((err) => {
  console.error('Redis connection error:', err);
});

//Mock role permissions database
const primaryRolePermissionsDB = {
  owner: ['order:read', 'order:write', 'order:delete', 'manage:permissions', 'revoke:users'],
  admin: ['order:read', 'order:write']
};

//Mock User
const primaryUsersDB = [
  { id: 1, username: 'owner_user', password: '123', role: 'owner' },
  { id: 2, username: 'admin_user', password: '123', role: 'admin' }
];

//Helper: Get permission (Redis first -> fallback to primary DB)
const getrolePermission = async (role) => {
  const cacheKey = `perms:role:${role}`;
  const cached = await redis.get(cacheKey)

  if (cached) {
    return JSON.parse(cached);
  }

  //cache miss: fallback to primary DB
  const perms = primaryRolePermissionsDB[role] || [];
  
  // fetch from primary DB and cache it
  await redis.set(cacheKey, JSON.stringify(perms), { EX: 3600 }); //cache for 1 hour
  return perms
}

const authZ = authorizePermission((req) => getrolePermission(req.user.role))

// Used by other services (e.g. order-service) to fetch the caller's current permissions
app.get('/check-permissions', authenticationJWT, async (req, res) => {
  try {
    const permissions = await getrolePermission(req.user.role)
    res.json({ role: req.user.role, permissions })
  } catch (err) {
    res.status(500).json({ message: 'Error loading permissions' })
  }
})


// authenticate route
app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  const user = primaryUsersDB.find(u => u.username === username && u.password === password);

  if (!user) {
    return res.status(401).json({ message: 'Invalid username or password' });
  }

  const payload = { userId: user.id, role: user.role };
  const accessToken = jwt.sign(payload, secret_key, { expiresIn: '1m' });
  const refreshToken = jwt.sign(payload, refresh_secret_key, { expiresIn: '7d' });

  //store Refresh token in Redis with 7 day auto expire
  await redis.set(`refreshToken:${refreshToken}`, JSON.stringify(payload), { EX: 7 * 24 * 60 * 60 }); // store refresh token in Redis for 7 days

  res.json({ accessToken, refreshToken });
})

app.post('/refresh-token', async (req, res) => {
  const refreshToken = req.body.refreshToken;
  if(!refreshToken) {
    return res.status(401).json({ message: 'Refresh Token is required' });
  }

  try {
    const decoded = jwt.verify(refreshToken, refresh_secret_key);
    const redisKey = `refreshToken:${refreshToken}`;

    //verify Refresh token is valid and not expired / revoke
    const isValid = await redis.get(redisKey);
    if(!isValid) {
      return res.status(403).json({ message: 'Invalid or revoked refresh token' });
    }

    const user = primaryUsersDB.find(u => u.id === decoded.userId);
    if(!user) {
      return res.status(403).json({ message: 'User not found' });
    }

    const newAccessToken = jwt.sign({ userId: user.id, role: user.role }, secret_key, { expiresIn: '15m' });
    
    res.json({ accessToken: newAccessToken });
  } catch (error) {
    res.status(403).json({ message: 'Invalid or expired refresh token' });
  }
})

app.post('/logout', async (req, res) => {
  //Delete Refresh Token from Redis
  const refreshToken = req.body.refreshToken;
  if(!refreshToken) {
    return res.status(401).json({ message: 'Refresh Token is required' });
  }

  //delete Refresh Token from Redis
  await redis.del(`refreshToken:${refreshToken}`);
  res.json({ message: 'Logged out successfully' });
})

//Owner update admin permissions
app.put('/permissions/admin', authenticationJWT, authZ('manage:permissions'), async (req, res) => {
  const {permissions} = req.body
  if(!Array.isArray(permissions)) {
    return res.status(400).json({ message: 'Permissions should be an array' });
  }

  //update primary db
  primaryRolePermissionsDB['admin'] = permissions;

  //update cache
  await redis.set(`perms:role:admin`, JSON.stringify(permissions), { EX: 3600 }); //cache for 1 hour  

  res.json({message: 'Admin permissions updated successfully', updatedPermissions: permissions});
})

//Owner force admin logout
app.post('/users/:id/revoke', authenticationJWT, authZ('revoke:users'), async (req, res) => {
  const targetUserId = parseInt(req.params.id);

  //find and delete all Refresg token in redis
  const keys = await redis.keys(`refreshToken:*`);
  if(keys.length > 0) {
    await redis.del(keys);
  }

  res.json({message: `All refresh tokens for user ${targetUserId} have been revoked`});
})


app.listen(3000, () => {
  console.log('Auth server running on port 3000');
});