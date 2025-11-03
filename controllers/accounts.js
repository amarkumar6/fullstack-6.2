const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const { signAccessToken, signRefreshToken, verifyRefreshToken } = require('../services/tokenService');

const DB_PATH = path.join(__dirname, '..', 'data', 'users.json');

function readDB() {
  return JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
}
function writeDB(data) {
  fs.writeFileSync(DB_PATH, JSON.stringify(data, null, 2));
}

async function signup(req, res) {
  const { username, password, role = 'customer' } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'username and password required' });

  const db = readDB();
  if (db.users.find(u => u.username === username)) return res.status(409).json({ error: 'username taken' });

  const hash = await bcrypt.hash(password, 10);
  const id = `u${Date.now()}`;
  const user = { id, username, passwordHash: hash, role, balance: 0 };
  db.users.push(user);
  writeDB(db);

  res.status(201).json({ message: 'user created', userId: id });
}

async function login(req, res) {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'username and password required' });

  const db = readDB();
  const user = db.users.find(u => u.username === username);
  if (!user) return res.status(401).json({ error: 'invalid credentials' });

  const ok = await bcrypt.compare(password, user.passwordHash);
  if (!ok) return res.status(401).json({ error: 'invalid credentials' });

  const payload = { sub: user.id, username: user.username, role: user.role };
  const accessToken = signAccessToken(payload);
  const refreshToken = signRefreshToken(payload);

  // store refresh token (simple)
  db.refreshTokens.push({ token: refreshToken, userId: user.id });
  writeDB(db);

  res.json({ accessToken, refreshToken });
}

function refresh(req, res) {
  const { refreshToken } = req.body;
  if (!refreshToken) return res.status(400).json({ error: 'refreshToken required' });

  const db = readDB();
  const stored = db.refreshTokens.find(r => r.token === refreshToken);
  if (!stored) return res.status(401).json({ error: 'Invalid refresh token' });

  try {
    const payload = verifyRefreshToken(refreshToken);
    const newAccess = signAccessToken({ sub: payload.sub, username: payload.username, role: payload.role });
    return res.json({ accessToken: newAccess });
  } catch (err) {
    return res.status(401).json({ error: 'Expired or invalid refresh token' });
  }
}

function logout(req, res) {
  const { refreshToken } = req.body;
  if (!refreshToken) return res.status(400).json({ error: 'refreshToken required' });

  const db = readDB();
  db.refreshTokens = db.refreshTokens.filter(r => r.token !== refreshToken);
  writeDB(db);
  res.json({ message: 'Logged out' });
}

function getBalance(req, res) {
  const db = readDB();
  const user = db.users.find(u => u.id === req.user.sub);
  if (!user) return res.status(404).json({ error: 'User not found' });
  res.json({ balance: user.balance });
}

function transfer(req, res) {
  const { toUsername, amount } = req.body;
  if (!toUsername || typeof amount !== 'number' || amount <= 0) return res.status(400).json({ error: 'Invalid input' });

  const db = readDB();
  const fromUser = db.users.find(u => u.id === req.user.sub);
  const toUser = db.users.find(u => u.username === toUsername);
  if (!fromUser || !toUser) return res.status(404).json({ error: 'User not found' });
  if (fromUser.balance < amount) return res.status(400).json({ error: 'Insufficient funds' });

  fromUser.balance -= amount;
  toUser.balance += amount;
  writeDB(db);

  res.json({ message: 'Transfer successful', from: fromUser.username, to: toUser.username, amount });
}

// Admin endpoint: list all accounts
function listAccounts(req, res) {
  const db = readDB();
  const safe = db.users.map(u => ({ id: u.id, username: u.username, role: u.role, balance: u.balance }));
  res.json({ accounts: safe });
}

module.exports = { signup, login, refresh, logout, getBalance, transfer, listAccounts };
