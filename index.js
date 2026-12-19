// index.js
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const db = require('./db');

const app = express();
app.use(cors());
app.use(express.json());

const PORT = process.env.PORT || 8080;
const JWT_SECRET = process.env.JWT_SECRET


app.get('/api/health', (req, res) => {
  res.json({ status: 'OK', message: 'Hello from Node.js on AWS!' });
});


// Middleware to verify JWT token on protected routes
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1]; // Expects: "Bearer <token>"
  if (!token) return res.status(401).json({ error: 'Access token required' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid or expired token' });
    req.user = user;
    next();
  });
}

// 1. REGISTER API
app.post('/api/auth/register', async (req, res) => {
  try {
    const { full_name, phone_number, bgmi_ign, bgmi_uid, password } = req.body;

    if (!full_name || !phone_number || !bgmi_ign || !bgmi_uid || !password) {
      return res.status(400).json({ error: 'All fields are required' });
    }

    if (password.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters' });
    }

    // Check if phone number or BGMI UID already exists
    const [existing] = await db.query(
      'SELECT id, phone_number, bgmi_uid FROM users WHERE phone_number = ? OR bgmi_uid = ?',
      [phone_number, bgmi_uid]
    );

    if (existing.length > 0) {
      const match = existing[0];
      const field = match.phone_number === phone_number ? 'Phone number' : 'BGMI UID';
      return res.status(409).json({ error: `${field} is already registered` });
    }

    // Hash the password
    const password_hash = await bcrypt.hash(password, 10);

    // Insert new user
    const [result] = await db.query(
      `INSERT INTO users (full_name, phone_number, bgmi_ign, bgmi_uid, password_hash)
       VALUES (?, ?, ?, ?, ?)`,
      [full_name.trim(), phone_number.trim(), bgmi_ign.trim(), bgmi_uid.trim(), password_hash]
    );

    // Generate JWT so user can be logged in right after registration
    const token = jwt.sign(
      { id: result.insertId, role: 'player' },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    return res.status(201).json({
      message: 'Registration successful',
      token,
      user: {
        id: result.insertId,
        full_name,
        phone_number,
        bgmi_ign,
        bgmi_uid,
        role: 'player'
      }
    });
  } catch (err) {
    console.error('Register error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

// 2. LOGIN API (using phone_number + password)
app.post('/api/auth/login', async (req, res) => {
  try {
    const { phone_number, password } = req.body;

    if (!phone_number || !password) {
      return res.status(400).json({ error: 'Phone number and password are required' });
    }

    const [rows] = await db.query(
      'SELECT id, full_name, phone_number, bgmi_ign, bgmi_uid, password_hash, role FROM users WHERE phone_number = ?',
      [phone_number.trim()]
    );

    if (rows.length === 0) {
      return res.status(401).json({ error: 'Invalid phone number or password' });
    }

    const user = rows[0];
    const isMatch = await bcrypt.compare(password, user.password_hash);
    if (!isMatch) {
      return res.status(401).json({ error: 'Invalid phone number or password' });
    }

    const token = jwt.sign(
      { id: user.id, role: user.role },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    return res.json({
      message: 'Login successful',
      token,
      user: {
        id: user.id,
        full_name: user.full_name,
        phone_number: user.phone_number,
        bgmi_ign: user.bgmi_ign,
        bgmi_uid: user.bgmi_uid,
        role: user.role
      }
    });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

// 3. GET LOGGED-IN USER PROFILE (Protected)
app.get('/api/auth/me', authenticateToken, async (req, res) => {
  try {
    const [rows] = await db.query(
      `SELECT id, full_name, phone_number, bgmi_ign, bgmi_uid, role, created_at
       FROM users WHERE id = ?`,
      [req.user.id]
    );

    if (rows.length === 0) return res.status(404).json({ error: 'User not found' });
    return res.json({ user: rows[0] });
  } catch (err) {
    console.error('Profile error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});


app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});