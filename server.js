require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const { run, get, all } = require('./db');

const app = express();
app.use(cors());
app.use(express.json());

const PORT = process.env.PORT || 3000;
const META_VERIFY_TOKEN = process.env.META_VERIFY_TOKEN || 'my_secret_verify_token_123';
const META_ACCESS_TOKEN = process.env.META_ACCESS_TOKEN || '';
const META_PHONE_NUMBER_ID = process.env.META_PHONE_NUMBER_ID || '';
const META_TEMPLATE_NAME = process.env.META_TEMPLATE_NAME || 'restaurant_offer_promo';
const DEFAULT_RESTAURANT_NAME = process.env.RESTAURANT_NAME || 'Our Restaurant';
const RESET_OTP_TTL_MS = 15 * 60 * 1000;
const RESET_OTP_MAX_ATTEMPTS = 5;

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
  return { salt, hash };
}

function verifySecret(value, salt, storedHash) {
  const calculated = hashPassword(value, salt).hash;
  const actual = Buffer.from(storedHash, 'hex');
  const provided = Buffer.from(calculated, 'hex');
  return actual.length === provided.length && crypto.timingSafeEqual(actual, provided);
}

function ownerResponse(owner) {
  return {
    id: owner.id,
    restaurantName: owner.restaurant_name,
    ownerName: owner.owner_name,
    email: owner.email,
    phone: owner.phone || '',
  };
}

// Helper: Send free-form WhatsApp text message (within 24h customer window)
async function sendWhatsAppText(to, bodyText) {
  if (!META_ACCESS_TOKEN || !META_PHONE_NUMBER_ID) {
    console.log(`[SIMULATED REPLY to ${to}]: ${bodyText}`);
    return { simulated: true };
  }
  const url = `https://graph.facebook.com/v20.0/${META_PHONE_NUMBER_ID}/messages`;
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${META_ACCESS_TOKEN}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      messaging_product: 'whatsapp',
      to,
      type: 'text',
      text: { body: bodyText },
    }),
  });
  return res.json();
}

// Helper: Send Meta-approved Marketing Template for Bulk Offers
async function sendWhatsAppTemplate(to, customerName, restaurantName, offerDetails, validTill) {
  if (!META_ACCESS_TOKEN || !META_PHONE_NUMBER_ID) {
    console.log(`[SIMULATED OFFER to ${to}]: Hi ${customerName}, ${offerDetails} (Valid till ${validTill})`);
    return { ok: true, simulated: true };
  }
  const url = `https://graph.facebook.com/v20.0/${META_PHONE_NUMBER_ID}/messages`;
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${META_ACCESS_TOKEN}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      messaging_product: 'whatsapp',
      to,
      type: 'template',
      template: {
        name: META_TEMPLATE_NAME,
        language: { code: 'en' },
        components: [
          {
            type: 'body',
            parameters: [
              { type: 'text', text: customerName || 'Guest' },
              { type: 'text', text: restaurantName || DEFAULT_RESTAURANT_NAME },
              { type: 'text', text: offerDetails },
              { type: 'text', text: validTill },
            ],
          },
        ],
      },
    }),
  });
  const data = await res.json();
  return { ok: res.ok && !data.error, data };
}

// 1. Health Check
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', message: 'Restaurant WhatsApp Automation Backend Running' });
});

// Owner authentication
app.post('/api/auth/signup', async (req, res) => {
  try {
    const restaurantName = (req.body.restaurantName || '').trim();
    const ownerName = (req.body.ownerName || '').trim();
    const email = (req.body.email || '').trim().toLowerCase();
    const phone = (req.body.phone || '').trim();
    const password = req.body.password || '';

    if (!restaurantName || !ownerName || !email || password.length < 6) {
      return res.status(400).json({ error: 'Restaurant name, owner name, email and a 6-character password are required' });
    }

    const existing = await get('SELECT id FROM owners WHERE email = ?', [email]);
    if (existing) {
      return res.status(409).json({ error: 'An account with this email already exists' });
    }

    const { salt, hash } = hashPassword(password);
    const inserted = await run(
      `INSERT INTO owners (restaurant_name, owner_name, email, phone, password_salt, password_hash)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [restaurantName, ownerName, email, phone, salt, hash]
    );
    const owner = await get('SELECT * FROM owners WHERE id = ?', [inserted.id]);
    res.status(201).json(ownerResponse(owner));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const email = (req.body.email || '').trim().toLowerCase();
    const password = req.body.password || '';
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    const owner = await get('SELECT * FROM owners WHERE email = ?', [email]);
    if (!owner) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const calculated = hashPassword(password, owner.password_salt).hash;
    const actual = Buffer.from(owner.password_hash, 'hex');
    const provided = Buffer.from(calculated, 'hex');
    if (actual.length !== provided.length || !crypto.timingSafeEqual(actual, provided)) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    res.json(ownerResponse(owner));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Forgot password: request a 6-digit reset OTP (valid for 15 minutes)
app.post('/api/auth/forgot-password', async (req, res) => {
  try {
    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ error: 'A valid email is required' });
    }

    const genericResponse = {
      success: true,
      message: 'If an account with this email exists, a 6-digit password reset code has been sent.',
    };

    const owner = await get('SELECT id, email FROM owners WHERE email = ?', [email]);
    if (!owner) {
      return res.json(genericResponse);
    }

    const otp = crypto.randomInt(100000, 1000000).toString();
    const { salt, hash } = hashPassword(otp);
    const expiresAt = Date.now() + RESET_OTP_TTL_MS;

    await run('UPDATE password_resets SET used = 1 WHERE owner_id = ? AND used = 0', [owner.id]);
    await run(
      `INSERT INTO password_resets (owner_id, otp_salt, otp_hash, expires_at)
       VALUES (?, ?, ?, ?)`,
      [owner.id, salt, hash, expiresAt]
    );

    // TODO: Integrate an email/SMS provider (e.g. Nodemailer/SMTP) and rate limiting for production.
    console.log(`[SIMULATED PASSWORD RESET OTP for ${owner.email}]: ${otp} (valid for 15 minutes)`);

    return res.json(genericResponse);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Reset password: verify OTP and set a new password
app.post('/api/auth/reset-password', async (req, res) => {
  try {
    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const otp = typeof req.body?.otp === 'string' ? req.body.otp.trim() : '';
    const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';

    if (!email || !otp || !newPassword) {
      return res.status(400).json({ error: 'Email, otp, and newPassword are required' });
    }
    if (!/^\d{6}$/.test(otp)) {
      return res.status(400).json({ error: 'Reset code must be a 6-digit number' });
    }
    if (newPassword.length < 6) {
      return res.status(400).json({ error: 'New password must be at least 6 characters' });
    }

    const owner = await get('SELECT id FROM owners WHERE email = ?', [email]);
    if (!owner) {
      return res.status(400).json({ error: 'Invalid or expired reset code' });
    }

    const resetRow = await get(
      `SELECT * FROM password_resets
       WHERE owner_id = ? AND used = 0
       ORDER BY id DESC
       LIMIT 1`,
      [owner.id]
    );
    if (!resetRow) {
      return res.status(400).json({ error: 'Invalid or expired reset code' });
    }

    if (resetRow.expires_at <= Date.now() || resetRow.attempts >= RESET_OTP_MAX_ATTEMPTS) {
      await run('UPDATE password_resets SET used = 1 WHERE id = ? AND used = 0', [resetRow.id]);
      return res.status(400).json({ error: 'Invalid or expired reset code' });
    }

    if (!verifySecret(otp, resetRow.otp_salt, resetRow.otp_hash)) {
      await run(
        `UPDATE password_resets
         SET attempts = attempts + 1,
             used = CASE WHEN attempts + 1 >= ? THEN 1 ELSE used END
         WHERE id = ? AND used = 0`,
        [RESET_OTP_MAX_ATTEMPTS, resetRow.id]
      );
      return res.status(400).json({ error: 'Invalid or expired reset code' });
    }

    const consumed = await run(
      `UPDATE password_resets
       SET used = 1
       WHERE id = ? AND used = 0 AND expires_at > ? AND attempts < ?`,
      [resetRow.id, Date.now(), RESET_OTP_MAX_ATTEMPTS]
    );
    if (consumed.changes !== 1) {
      return res.status(400).json({ error: 'Invalid or expired reset code' });
    }

    const { salt, hash } = hashPassword(newPassword);
    await run('UPDATE owners SET password_salt = ?, password_hash = ? WHERE id = ?', [
      salt,
      hash,
      owner.id,
    ]);
    await run('UPDATE password_resets SET used = 1 WHERE owner_id = ? AND used = 0', [owner.id]);

    return res.json({
      success: true,
      message: 'Password updated successfully. You can now log in with your new password.',
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 2. Meta Webhook Verification (GET)
app.get('/webhook', (req, res) => {
  const mode = req.query['hub.mode'];
  const token = req.query['hub.verify_token'];
  const challenge = req.query['hub.challenge'];

  if (mode === 'subscribe' && token === META_VERIFY_TOKEN) {
    console.log('Webhook verified by Meta!');
    return res.status(200).send(challenge);
  }
  return res.sendStatus(403);
});

// 3. Meta Webhook Receiver (POST) - Customer scans QR and sends feedback
app.post('/webhook', async (req, res) => {
  try {
    const entry = req.body.entry?.[0];
    const change = entry?.changes?.[0]?.value;
    const message = change?.messages?.[0];

    if (!message) {
      return res.sendStatus(200);
    }

    const phone = String(message.from || '').replace(/\D/g, '');
    if (!phone) {
      return res.sendStatus(200);
    }
    const name = change?.contacts?.[0]?.profile?.name || 'Guest';
    const text = (
      message.text?.body ||
      message.button?.text ||
      message.interactive?.button_reply?.title ||
      message.interactive?.list_reply?.title ||
      ''
    ).trim();

    // Handle Opt-out ("STOP" or "Stop Offers")
    if (text.toLowerCase() === 'stop' || text.toLowerCase() === 'stop offers') {
      await run('UPDATE customers SET opted_in = 0 WHERE phone = ?', [phone]);
      await sendWhatsAppText(phone, 'Aapko aage se offer messages band kar diye gaye hain. Dhanyavaad!');
      return res.sendStatus(200);
    }

    // Upsert Customer
    const existing = await get('SELECT * FROM customers WHERE phone = ?', [phone]);
    let customerId;

    if (existing) {
      customerId = existing.id;
      await run(
        `UPDATE customers
         SET name = ?, last_feedback = ?, visit_count = visit_count + 1, opted_in = 1, last_visit_at = CURRENT_TIMESTAMP
         WHERE id = ?`,
        [name, text, customerId]
      );
    } else {
      const inserted = await run(
        `INSERT INTO customers (phone, name, last_feedback, visit_count, opted_in)
         VALUES (?, ?, ?, 1, 1)`,
        [phone, name, text]
      );
      customerId = inserted.id;
    }

    // Save Feedback log
    if (text) {
      await run('INSERT INTO feedbacks (customer_id, message) VALUES (?, ?)', [customerId, text]);
    }

    // Send instant free Welcome / Thank You reply
    await sendWhatsAppText(
      phone,
      `Thank you ${name}! ${DEFAULT_RESTAURANT_NAME} mein visit aur feedback dene ke liye shukriya. Aapko hamare special discount offers isi WhatsApp par milte rahenge!`
    );

    return res.sendStatus(200);
  } catch (err) {
    console.error('Webhook Error:', err);
    return res.sendStatus(500);
  }
});

// 4. Admin API: Dashboard Stats
app.get('/api/stats', async (req, res) => {
  try {
    const totalCustomers = (await get('SELECT COUNT(*) as count FROM customers')).count;
    const optedInCustomers = (await get('SELECT COUNT(*) as count FROM customers WHERE opted_in = 1')).count;
    const totalFeedbacks = (await get('SELECT COUNT(*) as count FROM feedbacks')).count;
    const totalCampaigns = (await get('SELECT COUNT(*) as count FROM campaigns')).count;
    const recentFeedbacks = await all(`
      SELECT f.id, f.message, f.created_at, c.name, c.phone
      FROM feedbacks f
      JOIN customers c ON c.id = f.customer_id
      ORDER BY f.created_at DESC
      LIMIT 10
    `);

    res.json({
      totalCustomers,
      optedInCustomers,
      totalFeedbacks,
      totalCampaigns,
      recentFeedbacks,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 5. Admin API: Get All Customers
app.get('/api/customers', async (req, res) => {
  try {
    const search = (req.query.q || '').trim();
    let rows;
    if (search) {
      rows = await all(
        `SELECT * FROM customers
         WHERE name LIKE ? OR phone LIKE ? OR last_feedback LIKE ?
         ORDER BY last_visit_at DESC`,
        [`%${search}%`, `%${search}%`, `%${search}%`]
      );
    } else {
      rows = await all('SELECT * FROM customers ORDER BY last_visit_at DESC');
    }
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 6. Admin API: Toggle Customer Opt-In Status
app.patch('/api/customers/:id/opt', async (req, res) => {
  try {
    const { opted_in } = req.body;
    await run('UPDATE customers SET opted_in = ? WHERE id = ?', [opted_in ? 1 : 0, req.params.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 7. Admin API: Send Bulk Offer to All Opted-In Customers
app.post('/api/send-offer', async (req, res) => {
  try {
    const { restaurantName, offerDetails, validTill } = req.body;
    if (!offerDetails || !validTill) {
      return res.status(400).json({ error: 'offerDetails and validTill are required' });
    }

    const customers = await all('SELECT * FROM customers WHERE opted_in = 1');
    let sentCount = 0;
    let failedCount = 0;

    for (const c of customers) {
      try {
        const result = await sendWhatsAppTemplate(
          c.phone,
          c.name,
          restaurantName || DEFAULT_RESTAURANT_NAME,
          offerDetails,
          validTill
        );
        if (result.ok) sentCount++;
        else failedCount++;
      } catch (e) {
        failedCount++;
      }
    }

    await run(
      'INSERT INTO campaigns (offer_details, valid_till, sent_count, failed_count) VALUES (?, ?, ?, ?)',
      [offerDetails, validTill, sentCount, failedCount]
    );

    res.json({
      success: true,
      totalTargeted: customers.length,
      sentCount,
      failedCount,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 8. Admin API: Campaign History
app.get('/api/campaigns', async (req, res) => {
  try {
    const rows = await all('SELECT * FROM campaigns ORDER BY created_at DESC LIMIT 20');
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server running on http://0.0.0.0:${PORT}`);
});
