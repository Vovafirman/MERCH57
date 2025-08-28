const express = require('express');
const axios = require('axios');
const cors = require('cors');
const { randomUUID } = require('crypto');
require('dotenv').config({ path: '.env.local' });

const app = express();

// Webhook must read RAW body for signature verification
// Using raw body to compute HMAC over exact bytes; JSON parsing would alter whitespace/order and break signature
const raw = require('body-parser').raw;
app.post('/api/yookassa/webhook', raw({ type: '*/*' }), (req, res) => {
  const crypto = require('crypto');
  const sig = req.get('Webhook-Signature');
  const secret = process.env.YK_WEBHOOK_SECRET;
  const body = req.body instanceof Buffer ? req.body.toString('utf8') : String(req.body || '');

  const expected = crypto.createHmac('sha256', secret).update(body).digest('hex');
  if (!sig || sig !== expected) return res.status(401).send('invalid signature');

  let event;
  try { event = JSON.parse(body); } catch(e) { return res.sendStatus(400); }

  const type = event.event || event.type;
  const payment = event.object;

  // TODO: map to your order model via payment.metadata.order_id
  switch (type) {
    case 'payment.succeeded':
      // mark order as paid, unlock content, send email
      break;
    case 'payment.waiting_for_capture':
      // for two-stage payments (capture=false) you can capture here
      break;
    case 'payment.canceled':
      // cancel/fail
      break;
  }
  return res.sendStatus(200);
});

// Enable JSON for the rest of routes
app.use(express.json());
app.use(cors({ origin: true }));

// YooKassa creds (must be provided via env)
const SHOP_ID = process.env.YK_SHOP_ID;
const API_KEY = process.env.YK_API_KEY;
const WEBHOOK_SECRET = process.env.YK_WEBHOOK_SECRET;
const PUBLIC_BASE_URL = process.env.PUBLIC_BASE_URL;

if (!SHOP_ID || !API_KEY) {
  console.error('Missing YK_SHOP_ID or YK_API_KEY in .env.local');
}

// Helper to call YooKassa API
async function ykCreatePayment(amountRub, description, returnUrl, orderNumber, customer) {
  const payload = {
    amount: { value: amountRub.toFixed(2), currency: 'RUB' },
    capture: true,
    confirmation: { type: 'redirect', return_url: returnUrl },
    description: description || 'Оплата заказа',
    metadata: { orderNumber: orderNumber || '' }
  };

  if (customer && (customer.email || customer.phone)) {
    payload.receipt = {
      customer: {
        email: customer.email || undefined,
        phone: customer.phone || undefined
      },
      items: [{
        description: description || 'Товары',
        amount: { value: amountRub.toFixed(2), currency: 'RUB' },
        quantity: '1.00',
        vat_code: 1
      }]
    };
  }

  const resp = await axios.post('https://api.yookassa.ru/v3/payments', payload, {
    auth: { username: SHOP_ID, password: API_KEY },
    headers: {
      'Idempotence-Key': orderNumber ? `order-${orderNumber}` : `${Date.now()}-${Math.random().toString(16).slice(2)}`,
      'Content-Type': 'application/json',
    },
    timeout: 15000,
  });
  return resp.data;
}

async function ykGetPayment(paymentId) {
  const resp = await axios.get(`https://api.yookassa.ru/v3/payments/${paymentId}`, {
    auth: { username: SHOP_ID, password: API_KEY },
    timeout: 15000,
  });
  return resp.data;
}

// New generic YooKassa payment creator per requested signature
async function createYooPayment({ amountRub, description, returnUrl, orderId, customer, items, capture = true }) {
  const payload = {
    amount: { value: Number(amountRub).toFixed(2), currency: 'RUB' },
    capture,
    confirmation: { type: 'redirect', return_url: returnUrl },
    description,
    metadata: { order_id: String(orderId) },
    ...(items && items.length ? {
      receipt: {
        customer: {
          email: customer?.email || undefined,
          phone: (customer?.phone || '').replace(/\D/g, '') || undefined
        },
        items: items.map(p => ({
          description: String(p.name).slice(0, 128),
          quantity: String(p.quantity || 1),
          amount: { value: Number(p.price).toFixed(2), currency: 'RUB' },
          vat_code: 1,
          payment_subject: 'commodity',
          payment_mode: 'full_prepayment'
        }))
        // tax_system_code: <1..6>
      }
    } : {})
  };

  const resp = await axios.post('https://api.yookassa.ru/v3/payments', payload, {
    auth: { username: SHOP_ID, password: API_KEY },
    headers: { 'Idempotence-Key': randomUUID() },
    timeout: 15000,
  });
  return resp.data;
}

app.post('/api/create-payment', async (req, res) => {
  try {
    const { amount, description, returnUrl, orderNumber, customer } = req.body || {};
    const total = Number(amount);
    if (!Number.isFinite(total) || total <= 0) {
      return res.status(400).json({ error: 'Invalid amount' });
    }
    if (!returnUrl) {
      return res.status(400).json({ error: 'returnUrl is required' });
    }
    const payment = await ykCreatePayment(total, description, returnUrl, orderNumber, customer);
    return res.json({ id: payment.id, status: payment.status, confirmationUrl: payment.confirmation?.confirmation_url || null });
  } catch (e) {
    return res.status(500).json({ error: e?.response?.data || e.message || 'Payment error' });
  }
});

app.get('/api/payment-status/:id', async (req, res) => {
  try {
    const payment = await ykGetPayment(req.params.id);
    return res.json({ id: payment.id, status: payment.status, paid: !!payment.paid });
  } catch (e) {
    return res.status(500).json({ error: e?.response?.data || e.message || 'Status error' });
  }
});

// Optional helpers
app.get('/api/health', (req, res) => res.json({ ok: true }));

// Webhook stub (configure URL in YooKassa cabinet)
app.post('/api/yookassa/webhook', express.json({ type: '*/*' }), (req, res) => {
  try {
    console.log('Webhook:', JSON.stringify(req.body));
  } catch(_) {}
  res.sendStatus(200);
});

// Create payment: calculates total and calls createYooPayment
app.post('/api/payments/create', async (req, res) => {
  try {
    const { items = [], customer = {}, orderId } = req.body || {};
    if (!Array.isArray(items) || items.length === 0) {
      return res.status(400).json({ error: 'Invalid items', details: 'items must be a non-empty array' });
    }

    const total = items.reduce((sum, p) => {
      const price = Number(p.price) || 0;
      const qty = Number(p.quantity || 1) || 1;
      return sum + price * qty;
    }, 0);
    const amountRub = Math.max(0, Number(total.toFixed(2)));

    const generatedId = randomUUID();
    const safeOrderId = orderId || generatedId;
    const description = `Заказ #${safeOrderId}`;
    const returnUrl = `${PUBLIC_BASE_URL}/cart/return`;

    const payment = await createYooPayment({
      amountRub,
      description,
      returnUrl,
      orderId: safeOrderId,
      customer,
      items,
      capture: true
    });

    return res.json({ id: payment?.id, status: payment?.status, confirmation_url: payment?.confirmation?.confirmation_url || null });
  } catch (e) {
    // Log full error server-side for diagnostics, but do not leak provider details to client
    console.error('create_payment_failed:', e?.response?.data || e.message || e);
    return res.status(400).json({ error: 'create_payment_failed' });
  }
});

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => console.log(`YooKassa API server running on http://localhost:${PORT}`));


