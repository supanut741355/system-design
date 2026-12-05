//This is auth-server
require('dotenv').config();
const express = require('express');
const jwt = require('jsonwebtoken');

const app = express()
app.use(express.json());

const secret_key = process.env.SECRET_KEY

app.post('/login', (req, res) => {
  const { username, password } = req.body

  //mock username, password. In real application -> should check against a database 
  if(username === 'admin' && password === 'password') {
    const payload = { userId: '001', role: 'admin' }
    const token = jwt.sign(payload, secret_key, { expiresIn: '1h' })
    return res.json({ token })
  }
  res.status(401).json({ message: 'Invalid username or password' })
})

app.listen(3000, () => {
  console.log('Auth server running on port 3000')
})

