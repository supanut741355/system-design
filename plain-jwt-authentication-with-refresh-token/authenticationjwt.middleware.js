//Middleware_verify_JWT
require('dotenv').config();
const jwt = require('jsonwebtoken');

//Symmetric key for signing and verifying the JWT
const access_secret_key = process.env.ACCESS_SECRET_KEY

const authenticationJWT = (req, res, next) => {
  const authHeader = req.headers.authorization
  const token = authHeader && authHeader.split(' ')[1] // Bearer <token>

  if (!token) {
    return res.status(401).json({ message: 'No token provided' })
  }

  jwt.verify(token, access_secret_key, (err, decoded) => {
    if (err) return res.status(403).json({ message: 'Invalid token' })
    req.user = decoded
    next()
  })
}

module.exports = authenticationJWT