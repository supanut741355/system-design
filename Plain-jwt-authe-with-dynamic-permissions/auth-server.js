//This is auth-server
require('dotenv').config();
const express = require('express');
const jwt = require('jsonwebtoken');

const createAuthorizePermission = require('./middlware/authorization.middle.ware');
const authenticationJWT = require('./middlware/authentication.middleware');
const { rolePermissionsDB } = require('./db/role-permissions.db');

// Auth-server owns the permissions DB, so it reads it directly
const authorizePermission = createAuthorizePermission(
  (req) => rolePermissionsDB[req.user.role] || []
)


const app = express()
app.use(express.json());



const secret_key = process.env.SECRET_KEY

const userDB = [
  { id: 1, username: 'owner_user', password: '123', role: 'owner' },
  { id: 2, username: 'admin_user', password: '123', role: 'admin' }
]



app.post('/login', (req, res) => {
  const { username, password } = req.body
  const user = userDB.find(u => u.username === username && u.password === password) 
  if(!user) {
    return res.status(401).json({ message: 'Invalid username or password' })
  }

  const payload = { userId: user.id, role: user.role}
  const accessToken = jwt.sign(payload, secret_key, { expiresIn: '1h' })
  res.json({ accessToken, role: user.role })
})

//Update role:admin permission
app.put('/permissions/admin', authenticationJWT, authorizePermission('manage:permissions'),  (req, res) => {
  const {permissions} = req.body

  if(!Array.isArray(permissions)) {
    return res.status(400).json({ message: 'Permissions should be an array' })
  }

  //Update admin permission in DB
  rolePermissionsDB['admin'] = permissions

  res.json({
    message: 'Admin permissions updated successfully',
    updatedPermissions: rolePermissionsDB['admin']
  })
})

app.get('/check-permissions', authenticationJWT, (req, res) => {
  const userRole = req.user.role
  const currentPermissions = rolePermissionsDB[userRole] || []
  res.json({ role: userRole, permissions: currentPermissions })
})

app.listen(3000, () => {
  console.log('Auth server running on port 3000')
})
