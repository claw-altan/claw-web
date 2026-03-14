const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const path = require('path');
const fs = require('fs');

const app = express();
const server = http.createServer(app);
const wss = new WebSocket.Server({ server });

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || require('crypto').randomBytes(32).toString('hex');

// Simple user store (hashed password)
const USERS_FILE = path.join(__dirname, 'users.json');

function loadUsers() {
  try {
    return JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
  } catch {
    return {};
  }
}

function saveUsers(users) {
  fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2));
}

// Middleware
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Auth middleware
function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}

// Register
app.post('/api/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Missing fields' });
  
  const users = loadUsers();
  if (users[username]) return res.status(400).json({ error: 'User exists' });
  
  const hashed = await bcrypt.hash(password, 10);
  users[username] = { password: hashed, created: new Date().toISOString() };
  saveUsers(users);
  
  const token = jwt.sign({ username }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ token, username });
});

// Login
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  const users = loadUsers();
  const user = users[username];
  
  if (!user || !(await bcrypt.compare(password, user.password))) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  
  const token = jwt.sign({ username }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ token, username });
});

// Chat endpoint - uses OpenClaw gateway
app.post('/api/chat', authMiddleware, async (req, res) => {
  const { message } = req.body;
  if (!message) return res.status(400).json({ error: 'No message' });
  
  const { execSync } = require('child_process');
  
  try {
    // Use openclaw agent CLI to get response
    const result = execSync(`openclaw agent --message ${JSON.stringify(message)} --session web:${req.user.username} --json 2>/dev/null`, {
      timeout: 60000,
      encoding: 'utf8'
    });
    
    try {
      const data = JSON.parse(result);
      res.json({ reply: data.reply || data.message || data.text || result.trim() });
    } catch {
      res.json({ reply: result.trim() || 'No response' });
    }
  } catch (err) {
    console.error('Agent error:', err.message);
    // Fallback: simple response
    res.json({ reply: "I'm having trouble connecting to my brain right now. Try again in a moment! 🐾" });
  }
});

// Serve the chat UI
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`🐾 Claw Web running on http://0.0.0.0:${PORT}`);
});
