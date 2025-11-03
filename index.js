require('dotenv').config();
const express = require('express');
const bodyParser = express.json();
const logger = require('./middlewares/logger');
const { authenticate, authorize } = require('./middlewares/auth');
const acct = require('./controllers/accounts');

const app = express();
app.use(bodyParser);
app.use(logger);

// Auth routes
app.post('/signup', acct.signup);
app.post('/login', acct.login);
app.post('/refresh', acct.refresh);   // send { refreshToken }
app.post('/logout', acct.logout);

// Protected customer routes
app.get('/balance', authenticate, acct.getBalance);
app.post('/transfer', authenticate, acct.transfer);

// Admin route
app.get('/admin/accounts', authenticate, authorize('admin'), acct.listAccounts);

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`Banking API running on http://localhost:${port}`));
