// order-server: ตรวจ JWT ด้วย public key จาก auth-server (jwks) และตรวจ permission ด้วย dynamic permission จาก auth-server
import express from 'express';
import requireAuth from './middleware/auth.middleware.js';

// In-memory orders data
const orders = []
let nextId = 1

const app = express()
app.use(express.json())

app.get('/health', (req, res) => res.json({ok: true}))

app.get('/orders', requireAuth('orders:read'),async (req, res) => {
  res.json({
    user: req.user.id,
    verify_with_kid: req.user.kid,
    orders: orders.filter((o) => o.owner === req.user.id),
  })
})

app.post('/orders', requireAuth('orders:write'), async (req, res) => {
  const order = {
    id: nextId++,
    item: req.body.item,
    quantity: req.body.quantity,
    owner: req.user.id
  }
  orders.push(order)
  res.status(201).json(order)
})


app.listen(4000, () => {
  console.log('Order service running on port 4000')
})