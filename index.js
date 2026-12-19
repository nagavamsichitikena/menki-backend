// index.js
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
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


// Helper: Generate a clean shareable team code (e.g., MNK-A7F2)
function generateTeamCode() {
  const randomPart = crypto.randomBytes(2).toString('hex').toUpperCase(); // 4 hex chars
  return `MNK-${randomPart}`;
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

    return res.status(201).json({
      message: 'Registration successful',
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


// 1. CREATE TEAM API (Protected)
app.post('/api/teams', authenticateToken, async (req, res) => {
  const connection = await db.getConnection();
  try {
    const { team_name } = req.body;
    const userId = req.user.id;

    if (!team_name || team_name.trim().length < 2) {
      return res.status(400).json({ error: 'Team name must be at least 2 characters' });
    }

    const trimmedName = team_name.trim();

    await connection.beginTransaction();

    // Ensure the user is not already in a team
    const [existingMember] = await connection.query(
      'SELECT team_id FROM team_members WHERE user_id = ?',
      [userId]
    );
    if (existingMember.length > 0) {
      await connection.rollback();
      return res.status(409).json({ error: 'You are already part of a team' });
    }

    // Ensure team name is unique
    const [existingTeam] = await connection.query(
      'SELECT id FROM teams WHERE team_name = ?',
      [trimmedName]
    );
    if (existingTeam.length > 0) {
      await connection.rollback();
      return res.status(409).json({ error: 'Team name is already taken' });
    }

    // Generate a unique team_code
    let teamCode = generateTeamCode();
    let codeExists = true;
    let attempts = 0;
    while (codeExists && attempts < 5) {
      const [codeCheck] = await connection.query(
        'SELECT id FROM teams WHERE team_code = ?',
        [teamCode]
      );
      if (codeCheck.length === 0) {
        codeExists = false;
      } else {
        teamCode = generateTeamCode();
        attempts++;
      }
    }

    // Insert team with creator as captain_id (Team Owner)
    const [teamResult] = await connection.query(
      'INSERT INTO teams (team_name, team_code, captain_id) VALUES (?, ?, ?)',
      [trimmedName, teamCode, userId]
    );
    const teamId = teamResult.insertId;

    // Add creator into team_members as 'captain'
    await connection.query(
      `INSERT INTO team_members (team_id, user_id, member_role)
       VALUES (?, ?, 'captain')`,
      [teamId, userId]
    );

    await connection.commit();

    return res.status(201).json({
      message: 'Team created successfully',
      team: {
        id: teamId,
        team_name: trimmedName,
        team_code: teamCode,
        captain_id: userId,
        member_count: 1,
        max_members: 5
      }
    });
  } catch (err) {
    await connection.rollback();
    console.error('Create team error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  } finally {
    connection.release();
  }
});

// 2. JOIN TEAM API (Protected)
app.post('/api/teams/join', authenticateToken, async (req, res) => {
  const connection = await db.getConnection();
  try {
    const { team_code } = req.body;
    const userId = req.user.id;

    if (!team_code || !team_code.trim()) {
      return res.status(400).json({ error: 'Team code is required' });
    }

    const normalizedCode = team_code.trim().toUpperCase();

    await connection.beginTransaction();

    // Ensure the user is not already in a team
    const [existingMember] = await connection.query(
      'SELECT team_id FROM team_members WHERE user_id = ?',
      [userId]
    );
    if (existingMember.length > 0) {
      await connection.rollback();
      return res.status(409).json({ error: 'You are already part of a team' });
    }

    // Find the team by team_code
    const [teams] = await connection.query(
      'SELECT id, team_name, team_code, captain_id FROM teams WHERE team_code = ?',
      [normalizedCode]
    );
    if (teams.length === 0) {
      await connection.rollback();
      return res.status(404).json({ error: 'Invalid team code. Team not found.' });
    }

    const team = teams[0];

    // Lock rows and count current members to enforce max 5 limit safely
    const [members] = await connection.query(
      'SELECT id FROM team_members WHERE team_id = ? FOR UPDATE',
      [team.id]
    );

    if (members.length >= 5) {
      await connection.rollback();
      return res.status(400).json({ error: 'Team is already full (maximum 5 members)' });
    }

    // Add player as a regular member
    await connection.query(
      `INSERT INTO team_members (team_id, user_id, member_role)
       VALUES (?, ?, 'member')`,
      [team.id, userId]
    );

    await connection.commit();

    return res.status(200).json({
      message: 'Joined team successfully',
      team: {
        id: team.id,
        team_name: team.team_name,
        team_code: team.team_code,
        captain_id: team.captain_id,
        member_count: members.length + 1,
        max_members: 5
      }
    });
  } catch (err) {
    await connection.rollback();
    console.error('Join team error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  } finally {
    connection.release();
  }
});

// 3. GET MY TEAM DETAILS API (Protected)
app.get('/api/teams/my-team', authenticateToken, async (req, res) => {
  try {
    const userId = req.user.id;

    // Find the team the logged-in user belongs to
    const [teamRows] = await db.query(
      `SELECT
         t.id,
         t.team_name,
         t.team_code,
         t.captain_id,
         t.created_at,
         u.full_name AS owner_name,
         u.bgmi_ign AS owner_ign
       FROM team_members tm
       JOIN teams t ON tm.team_id = t.id
       JOIN users u ON t.captain_id = u.id
       WHERE tm.user_id = ?`,
      [userId]
    );

    if (teamRows.length === 0) {
      return res.status(404).json({ error: 'You are not part of any team yet' });
    }

    const team = teamRows[0];

    // Fetch all members of the team (captain first)
    const [members] = await db.query(
      `SELECT
         u.id AS user_id,
         u.full_name,
         u.bgmi_ign,
         u.bgmi_uid,
         tm.member_role,
         tm.joined_at
       FROM team_members tm
       JOIN users u ON tm.user_id = u.id
       WHERE tm.team_id = ?
       ORDER BY (tm.member_role = 'captain') DESC, tm.joined_at ASC`,
      [team.id]
    );

    return res.json({
      team: {
        id: team.id,
        team_name: team.team_name,
        team_code: team.team_code,
        captain_id: team.captain_id,
        owner_name: team.owner_name,
        owner_ign: team.owner_ign,
        is_owner: team.captain_id === userId,
        member_count: members.length,
        min_members: 4,
        max_members: 5,
        is_ready_for_scrims: members.length >= 4,
        created_at: team.created_at,
        members
      }
    });
  } catch (err) {
    console.error('Get my team error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});