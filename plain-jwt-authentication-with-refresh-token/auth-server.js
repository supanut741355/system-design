//This is auth-server
require('dotenv').config();
const express = require('express');
const jwt = require('jsonwebtoken');

const app = express()
app.use(express.json());


const access_secret_key = process.env.ACCESS_SECRET_KEY
const refresh_secret_key = process.env.REFRESH_SECRET_KEY


// Mock Database for store using Refresh Token 
let refreshTokensDB = new Set();

app.post('/login', (req, res) => {
  const { username, password } = req.body

  //mock username, password. In real application -> should check against a database 
  if(username === 'admin' && password === 'password') {
    const payload = { userId: '001', role: 'admin' }
    const accessToken = jwt.sign(payload, access_secret_key, { expiresIn: '1m' })
    const refreshToken = jwt.sign(payload, refresh_secret_key, { expiresIn: '7d' });

    // Save Refresh Token ลง DB
    refreshTokensDB.add(refreshToken);

    return res.json({ accessToken, refreshToken });
  }
  res.status(401).json({ message: 'Invalid username or password' })
})

//Refresh: Use Refresh Token to request new Access Token 
app.post('/refresh-token', (req, res) => {
  const {refreshToken} = req.body
  //Validate Refresh Token is comed with body?
  if(!refreshToken) {
    return res.status(401).json({ message: 'Refresh Token is required' });
  }

  //Validate Refresh Token is valid and not expired
  if (!refreshTokensDB.has(refreshToken)) return res.sendStatus(403);


  jwt.verify(refreshToken, refresh_secret_key, (err, decoded) => {
    //validate Refresh Token is valid and not expired
    if (err) return res.sendStatus(403);

    const payload = { userId: decoded.userId, role: decoded.role };

    //Create new Access Token
    const accessToken = jwt.sign(payload, access_secret_key, { expiresIn: '15m' });
    res.json({ accessToken });
  });
})

//Logout: Delete Refresh Token from DB
app.post('/logout', (req, res) => {
  const {refreshToken} = req.body
  //Validate Refresh Token is comed with body?
  if(!refreshToken) {
    return res.status(401).json({ message: 'Refresh Token is required' });
  }

  //delete Refresh Token from DB
  refreshTokensDB.delete(refreshToken);
  res.json({ message: 'Logged out successfully' });
})

app.get('/refresh-tokens', (req, res) => {
  res.json({ refreshTokens: Array.from(refreshTokensDB) });
})



app.listen(3000, () => {
  console.log('Auth server running on port 3000')
})

