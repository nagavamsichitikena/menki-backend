// index.js
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const db = require('./db');
const createRegistrationWorkbook = require('./tournamentWorkbook');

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

function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Administrator access required' });
  }

  next();
}

function validateTournament(input) {
  const {
    title, label, description, scheduled_at, format, maps, extra_info, color,
  } = input || {};
  const dateParts = typeof scheduled_at === 'string'
    ? /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/.exec(scheduled_at)
    : null;
  const parsedDate = dateParts
    ? new Date(Date.UTC(
      Number(dateParts[1]),
      Number(dateParts[2]) - 1,
      Number(dateParts[3]),
      Number(dateParts[4]),
      Number(dateParts[5])
    ))
    : null;
  const validDateTime = dateParts
    && parsedDate.getUTCFullYear() === Number(dateParts[1])
    && parsedDate.getUTCMonth() === Number(dateParts[2]) - 1
    && parsedDate.getUTCDate() === Number(dateParts[3])
    && parsedDate.getUTCHours() === Number(dateParts[4])
    && parsedDate.getUTCMinutes() === Number(dateParts[5]);

  if (
    typeof title !== 'string' || !title.trim() || title.trim().length > 120
    || typeof label !== 'string' || !label.trim() || label.trim().length > 60
    || typeof description !== 'string' || !description.trim()
    || !validDateTime
    || typeof format !== 'string' || !format.trim() || format.trim().length > 160
    || typeof maps !== 'string' || !maps.trim() || maps.trim().length > 255
    || typeof extra_info !== 'string' || !extra_info.trim() || extra_info.trim().length > 255
    || !['amber', 'crimson', 'cyan'].includes(color)
  ) {
    return null;
  }

  return {
    title: title.trim(),
    label: label.trim(),
    description: description.trim(),
    scheduled_at: `${scheduled_at.replace('T', ' ')}:00`,
    format: format.trim(),
    maps: maps.trim(),
    extra_info: extra_info.trim(),
    color,
  };
}

// Helper: Generate a clean shareable team code (e.g., MNK-A7F2)
function generateTeamCode() {
  const randomPart = crypto.randomBytes(2).toString('hex').toUpperCase(); // 4 hex chars
  return `MNK-${randomPart}`;
}

// 1. REGISTER API
app.post('/api/auth/register', async (req, res) => {
  try {
    const {
      full_name, email, phone_number, bgmi_ign, bgmi_uid, password,
    } = req.body;
    const normalizedEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';

    if (!full_name || !normalizedEmail || !phone_number || !bgmi_ign || !bgmi_uid || !password) {
      return res.status(400).json({ error: 'All fields are required' });
    }

    if (
      normalizedEmail.length > 254
      || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)
    ) {
      return res.status(400).json({ error: 'Enter a valid email address' });
    }

    if (password.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters' });
    }

    // Check if email, phone number, or BGMI UID already exists
    const [existing] = await db.query(
      `SELECT id, email, phone_number, bgmi_uid
       FROM users WHERE email = ? OR phone_number = ? OR bgmi_uid = ?`,
      [normalizedEmail, phone_number.trim(), bgmi_uid.trim()]
    );

    if (existing.length > 0) {
      const match = existing[0];
      const field = match.email === normalizedEmail
        ? 'Email'
        : match.phone_number === phone_number.trim()
          ? 'Phone number'
          : 'BGMI UID';
      return res.status(409).json({ error: `${field} is already registered` });
    }

    // Hash the password
    const password_hash = await bcrypt.hash(password, 10);

    // Insert new user
    const [result] = await db.query(
      `INSERT INTO users (full_name, email, phone_number, bgmi_ign, bgmi_uid, password_hash)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [
        full_name.trim(),
        normalizedEmail,
        phone_number.trim(),
        bgmi_ign.trim(),
        bgmi_uid.trim(),
        password_hash,
      ]
    );

    return res.status(201).json({
      message: 'Registration successful',
      user: {
        id: result.insertId,
        full_name,
        email: normalizedEmail,
        phone_number: phone_number.trim(),
        bgmi_ign,
        bgmi_uid,
        role: 'player'
      }
    });
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({ error: 'Email, phone number, or BGMI UID is already registered' });
    }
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
      'SELECT id, full_name, email, phone_number, bgmi_ign, bgmi_uid, password_hash, role FROM users WHERE phone_number = ?',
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
        email: user.email,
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
      `SELECT id, full_name, email, phone_number, bgmi_ign, bgmi_uid, role, created_at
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

app.get('/api/tournaments', async (req, res) => {
  try {
    const [rows] = await db.query(
      `SELECT
         t.id, t.title, t.label, t.description,
         DATE_FORMAT(t.scheduled_at, '%Y-%m-%dT%H:%i') AS scheduled_at,
         t.format, t.maps, t.extra_info, t.color, t.registration_open,
         COUNT(r.id) AS registered_count
       FROM tournaments t
       LEFT JOIN tournament_registrations r ON r.tournament_id = t.id
       GROUP BY t.id
       ORDER BY t.scheduled_at ASC, t.id ASC`
    );

    return res.json({
      tournaments: rows.map((row) => ({
        ...row,
        registered_count: Number(row.registered_count),
        capacity: 16,
        registration_open: Boolean(row.registration_open) && Number(row.registered_count) < 16,
      })),
    });
  } catch (err) {
    console.error('List tournaments error:', err);
    return res.status(500).json({ error: 'Could not load tournaments' });
  }
});

app.get('/api/admin/tournaments', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const [rows] = await db.query(
      `SELECT
         t.id, t.title, t.label, t.description,
         DATE_FORMAT(t.scheduled_at, '%Y-%m-%dT%H:%i') AS scheduled_at,
         t.format, t.maps, t.extra_info, t.color, t.registration_open,
         COUNT(r.id) AS registered_count
       FROM tournaments t
       LEFT JOIN tournament_registrations r ON r.tournament_id = t.id
       GROUP BY t.id
       ORDER BY t.scheduled_at ASC, t.id ASC`
    );

    const [registrations] = await db.query(
      `SELECT
         r.tournament_id, tm.team_name, tm.team_code, u.full_name AS captain_name,
         r.contact_email, r.contact_phone,
         DATE_FORMAT(r.created_at, '%Y-%m-%d %H:%i:%s') AS registered_at
       FROM tournament_registrations r
       JOIN teams tm ON tm.id = r.team_id
       JOIN users u ON u.id = r.captain_user_id
       ORDER BY r.created_at ASC`
    );
    const registrationsByTournament = new Map();
    for (const registration of registrations) {
      const tournamentRegistrations = registrationsByTournament.get(registration.tournament_id) || [];
      tournamentRegistrations.push(registration);
      registrationsByTournament.set(registration.tournament_id, tournamentRegistrations);
    }

    return res.json({
      tournaments: rows.map((row) => ({
        ...row,
        registered_count: Number(row.registered_count),
        capacity: 16,
        registration_open: Boolean(row.registration_open) && Number(row.registered_count) < 16,
        registered_teams: registrationsByTournament.get(row.id) || [],
      })),
    });
  } catch (err) {
    console.error('List admin tournaments error:', err);
    return res.status(500).json({ error: 'Could not load tournament registrations' });
  }
});

app.get('/api/admin/teams', authenticateToken, requireAdmin, async (req, res) => {
  try {
    const [rows] = await db.query(
      `SELECT
         t.id AS team_id, t.team_name, t.team_code, t.created_at,
         captain.id AS captain_user_id, captain.full_name AS captain_name,
         captain.bgmi_ign AS captain_ign, captain.bgmi_uid AS captain_uid,
         captain.phone_number AS captain_phone,
         member.id AS member_user_id, member.full_name AS member_name,
         member.bgmi_ign AS member_ign, member.bgmi_uid AS member_uid,
         member.phone_number AS member_phone, tm.member_role, tm.joined_at
       FROM teams t
       JOIN users captain ON captain.id = t.captain_id
       LEFT JOIN team_members tm ON tm.team_id = t.id
       LEFT JOIN users member ON member.id = tm.user_id
       ORDER BY t.created_at DESC, t.id DESC,
         (tm.member_role = 'captain') DESC, tm.joined_at ASC`
    );

    const teamsById = new Map();
    for (const row of rows) {
      let team = teamsById.get(row.team_id);
      if (!team) {
        team = {
          id: row.team_id,
          team_name: row.team_name,
          team_code: row.team_code,
          created_at: row.created_at,
          captain: {
            user_id: row.captain_user_id,
            full_name: row.captain_name,
            bgmi_ign: row.captain_ign,
            bgmi_uid: row.captain_uid,
            phone_number: row.captain_phone,
          },
          members: [],
        };
        teamsById.set(row.team_id, team);
      }

      if (row.member_user_id) {
        team.members.push({
          user_id: row.member_user_id,
          full_name: row.member_name,
          bgmi_ign: row.member_ign,
          bgmi_uid: row.member_uid,
          phone_number: row.member_phone,
          member_role: row.member_role,
          joined_at: row.joined_at,
        });
      }
    }

    return res.json({ teams: Array.from(teamsById.values()) });
  } catch (err) {
    console.error('List admin teams error:', err);
    return res.status(500).json({ error: 'Could not load team details' });
  }
});

app.get('/api/admin/tournaments/:id/export', authenticateToken, requireAdmin, async (req, res) => {
  const tournamentId = Number(req.params.id);
  if (!Number.isSafeInteger(tournamentId) || tournamentId < 1) {
    return res.status(400).json({ error: 'Invalid tournament' });
  }

  try {
    const [tournaments] = await db.query(
      `SELECT title, DATE_FORMAT(scheduled_at, '%Y-%m-%d %H:%i') AS scheduled_at
       FROM tournaments WHERE id = ?`,
      [tournamentId]
    );
    if (tournaments.length === 0) {
      return res.status(404).json({ error: 'Tournament not found' });
    }

    const [rows] = await db.query(
      `SELECT
         r.id AS registration_id, r.contact_email, r.contact_phone,
         DATE_FORMAT(r.created_at, '%Y-%m-%d %H:%i:%s') AS registered_at,
         t.team_name, t.team_code,
         captain.full_name AS captain_name, captain.bgmi_ign AS captain_ign,
         tm.member_role,
         member.full_name AS member_name, member.bgmi_ign AS member_ign,
         member.bgmi_uid AS member_uid
       FROM tournament_registrations r
       JOIN teams t ON t.id = r.team_id
       JOIN users captain ON captain.id = r.captain_user_id
       LEFT JOIN team_members tm ON tm.team_id = t.id
       LEFT JOIN users member ON member.id = tm.user_id
       WHERE r.tournament_id = ?
       ORDER BY r.created_at ASC, (tm.member_role = 'captain') DESC, tm.joined_at ASC`,
      [tournamentId]
    );

    const registrationsById = new Map();
    for (const row of rows) {
      let registration = registrationsById.get(row.registration_id);
      if (!registration) {
        registration = {
          ...row,
          members: [],
        };
        registrationsById.set(row.registration_id, registration);
      }
      if (row.member_name) {
        registration.members.push({
          name: row.member_name,
          ign: row.member_ign,
          uid: row.member_uid,
        });
      }
    }

    const headers = [
      'Team Name',
      'Team ID',
      'Captain Name',
      'Captain IGN',
      'Contact Email',
      'Contact Phone',
      'Registered At',
    ];
    for (let memberNumber = 1; memberNumber <= 5; memberNumber += 1) {
      headers.push(
        `Player ${memberNumber} Name`,
        `Player ${memberNumber} IGN`,
        `Player ${memberNumber} BGMI UID`
      );
    }

    const registrationRows = [];
    for (const registration of registrationsById.values()) {
      const row = [
        registration.team_name,
        registration.team_code,
        registration.captain_name,
        registration.captain_ign,
        registration.contact_email,
        registration.contact_phone,
        registration.registered_at,
      ];
      for (let index = 0; index < 5; index += 1) {
        const member = registration.members[index];
        row.push(member?.name || '', member?.ign || '', member?.uid || '');
      }
      registrationRows.push(row);
    }

    const safeTitle = tournaments[0].title.replace(/[^\w-]+/g, '-').replace(/^-|-$/g, '') || 'tournament';
    const fileName = `${safeTitle}-registrations.xlsx`;
    const fileBuffer = createRegistrationWorkbook(
      tournaments[0].title,
      tournaments[0].scheduled_at,
      headers,
      registrationRows
    );
    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    res.setHeader('Content-Disposition', `attachment; filename="${fileName}"`);
    return res.send(Buffer.from(fileBuffer));
  } catch (err) {
    console.error('Export tournament registrations error:', err);
    return res.status(500).json({ error: 'Could not export tournament registrations' });
  }
});

app.post('/api/admin/tournaments', authenticateToken, requireAdmin, async (req, res) => {
  const tournament = validateTournament(req.body);
  if (!tournament) {
    return res.status(400).json({ error: 'Please provide valid tournament details' });
  }

  try {
    const [result] = await db.query(
      `INSERT INTO tournaments
         (title, label, description, scheduled_at, format, maps, extra_info, color)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        tournament.title,
        tournament.label,
        tournament.description,
        tournament.scheduled_at,
        tournament.format,
        tournament.maps,
        tournament.extra_info,
        tournament.color,
      ]
    );

    return res.status(201).json({ id: result.insertId });
  } catch (err) {
    console.error('Create tournament error:', err);
    return res.status(500).json({ error: 'Could not create tournament' });
  }
});

app.patch('/api/admin/tournaments/:id', authenticateToken, requireAdmin, async (req, res) => {
  const tournament = validateTournament(req.body);
  const tournamentId = Number(req.params.id);
  if (!Number.isSafeInteger(tournamentId) || tournamentId < 1 || !tournament) {
    return res.status(400).json({ error: 'Please provide valid tournament details' });
  }

  try {
    const [result] = await db.query(
      `UPDATE tournaments
       SET title = ?, label = ?, description = ?, scheduled_at = ?, format = ?,
           maps = ?, extra_info = ?, color = ?
       WHERE id = ?`,
      [
        tournament.title,
        tournament.label,
        tournament.description,
        tournament.scheduled_at,
        tournament.format,
        tournament.maps,
        tournament.extra_info,
        tournament.color,
        tournamentId,
      ]
    );
    if (result.affectedRows === 0) {
      return res.status(404).json({ error: 'Tournament not found' });
    }

    return res.json({ message: 'Tournament updated' });
  } catch (err) {
    console.error('Update tournament error:', err);
    return res.status(500).json({ error: 'Could not update tournament' });
  }
});

app.patch('/api/admin/tournaments/:id/registration', authenticateToken, requireAdmin, async (req, res) => {
  const tournamentId = Number(req.params.id);
  if (
    !Number.isSafeInteger(tournamentId)
    || tournamentId < 1
    || typeof req.body?.registration_open !== 'boolean'
  ) {
    return res.status(400).json({ error: 'Registration status must be true or false' });
  }

  try {
    const [result] = await db.query(
      'UPDATE tournaments SET registration_open = ? WHERE id = ?',
      [req.body.registration_open, tournamentId]
    );
    if (result.affectedRows === 0) {
      return res.status(404).json({ error: 'Tournament not found' });
    }

    return res.json({ message: 'Registration status updated' });
  } catch (err) {
    console.error('Update tournament registration status error:', err);
    return res.status(500).json({ error: 'Could not update registration status' });
  }
});

app.post('/api/tournaments/:id/register', authenticateToken, async (req, res) => {
  const tournamentId = Number(req.params.id);
  const contactEmail = typeof req.body?.contact_email === 'string'
    ? req.body.contact_email.trim()
    : '';
  const contactPhone = typeof req.body?.contact_phone === 'string'
    ? req.body.contact_phone.trim()
    : '';

  if (!Number.isSafeInteger(tournamentId) || tournamentId < 1) {
    return res.status(400).json({ error: 'Invalid tournament' });
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(contactEmail) || contactEmail.length > 254) {
    return res.status(400).json({ error: 'Enter a valid contact email' });
  }
  if (!/^[+()\d\s-]{7,20}$/.test(contactPhone)) {
    return res.status(400).json({ error: 'Enter a valid contact phone number' });
  }

  const connection = await db.getConnection();
  try {
    await connection.beginTransaction();

    const [teams] = await connection.query(
      'SELECT id, team_name, team_code, captain_id FROM teams WHERE captain_id = ? FOR UPDATE',
      [req.user.id]
    );
    if (teams.length === 0) {
      await connection.rollback();
      return res.status(409).json({ error: 'Only a team captain can register a team' });
    }

    const team = teams[0];
    const [members] = await connection.query(
      'SELECT COUNT(*) AS member_count FROM team_members WHERE team_id = ?',
      [team.id]
    );
    const memberCount = Number(members[0].member_count);
    if (memberCount < 4 || memberCount > 5) {
      await connection.rollback();
      return res.status(400).json({ error: 'Your team must have 4 or 5 members to register' });
    }

    const [tournaments] = await connection.query(
      'SELECT id, registration_open FROM tournaments WHERE id = ? FOR UPDATE',
      [tournamentId]
    );
    if (tournaments.length === 0) {
      await connection.rollback();
      return res.status(404).json({ error: 'Tournament not found' });
    }
    if (!tournaments[0].registration_open) {
      await connection.rollback();
      return res.status(409).json({ error: 'Registration is closed for this tournament' });
    }

    const [existing] = await connection.query(
      'SELECT id FROM tournament_registrations WHERE tournament_id = ? AND team_id = ?',
      [tournamentId, team.id]
    );
    if (existing.length > 0) {
      await connection.rollback();
      return res.status(409).json({ error: 'Your team is already registered' });
    }

    const [counts] = await connection.query(
      'SELECT COUNT(*) AS registered_count FROM tournament_registrations WHERE tournament_id = ?',
      [tournamentId]
    );
    if (Number(counts[0].registered_count) >= 16) {
      await connection.rollback();
      return res.status(409).json({ error: 'All 16 tournament slots are full' });
    }

    await connection.query(
      `INSERT INTO tournament_registrations
         (tournament_id, team_id, captain_user_id, contact_email, contact_phone)
       VALUES (?, ?, ?, ?, ?)`,
      [tournamentId, team.id, req.user.id, contactEmail, contactPhone]
    );
    await connection.commit();

    return res.status(201).json({
      message: 'Team registered successfully',
      team_name: team.team_name,
      team_code: team.team_code,
      member_count: memberCount,
    });
  } catch (err) {
    await connection.rollback();
    if (err.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({ error: 'Your team is already registered' });
    }
    console.error('Tournament registration error:', err);
    return res.status(500).json({ error: 'Could not register your team' });
  } finally {
    connection.release();
  }
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});