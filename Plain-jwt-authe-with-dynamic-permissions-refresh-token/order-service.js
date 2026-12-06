require('dotenv').config();
const express = require('express');
const authenticationJWT = require('./middleware/authentication.middleware');
const { authorizePermission } = require('./middleware/authorization.middle.ware');

const app = express()

const AUTH_SERVER_URL = process.env.AUTH_SERVER_URL || 'http://localhost:3000'

const authZPermission = authorizePermission(async (req) => {
  const response = await fetch(`${AUTH_SERVER_URL}/check-permissions`, {
    headers: { authorization: req.headers.authorization }
  })
  if (!response.ok) throw new Error(`auth-server responded ${response.status}`)
  const { permissions } = await response.json()
  return permissions
})


app.use(express.json());

const orders = [
  { id: 1, item: 'Laptop', quantity: 1 },
  { id: 2, item: 'Phone', quantity: 2 },
  { id: 3, item: 'Tablet', quantity: 3 }
]

app.get('/orders', authenticationJWT, authZPermission('order:read'), (req, res) => {
  console.log('yoyo cal read');
  
  res.json(orders)
})

app.delete('/orders/:id', authenticationJWT, authZPermission('order:delete'), (req, res) => {
  console.log('yiyi');
  
  const orderId = parseInt(req.params.id)
  const orderIndex = orders.findIndex(order => order.id === orderId)

  if (orderIndex === -1) {
    return res.status(404).json({ message: 'Order not found' })
  }

  orders.splice(orderIndex, 1)
  res.json({ message: `Order ${orderId} deleted delete by` + req.user.role })
})

app.listen(4000, () => {
  console.log('Service A running on port 4000')
})