//Middleware_verify_JWT
require('dotenv').config();
const jwt = require('jsonwebtoken');

//Symmetric key for signing and verifying the JWT
const secret_key = process.env.SECRET_KEY
console.log("🚀 ~ secret_key:", secret_key)

const authenticationJWT = (req, res, next) => {
  const authHeader = req.headers.authorization
  const token = authHeader && authHeader.split(' ')[1] // Bearer <token>

  if (!token) {
    return res.status(401).json({ message: 'No token provided' })
  }

  jwt.verify(token, secret_key, (err, decoded) => {
    if (err) return res.status(403).json({ message: 'Invalid token', error: err.message })
    req.user = decoded
    next()
  })
}

module.exports = authenticationJWT