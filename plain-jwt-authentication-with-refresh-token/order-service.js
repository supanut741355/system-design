const express = require('express');
const app = express()
const authenticationJWT = require('./authenticationjwt.middleware')

app.use(express.json());

const orders = [
  { id: 1, item: 'Laptop', quantity: 1 },
  { id: 2, item: 'Phone', quantity: 2 },
  { id: 3, item: 'Tablet', quantity: 3 }
]

app.get('/orders', authenticationJWT,(req, res) => {
  res.json(orders)
})

app.listen(4000, () => {
  console.log('Service A running on port 4000')
})