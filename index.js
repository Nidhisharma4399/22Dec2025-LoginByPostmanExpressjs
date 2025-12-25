const express = require('express');
const mysql = require('mysql2');
const crypto = require('crypto');

const app = express();
const port = 3000;
app.use(express.json());

// MySQL database connection
const db = mysql.createConnection({
  host: 'localhost',
    user:'root',
    password: '',
    database: 'justdial_db'
});


db.connect((err) => {
  if (err) {
    console.error('Error connecting to database:', err);
    return;
  }
    console.log('Connected to database');
});

// User registration endpoint
// ================= REGISTER =================
app.post('/api/auth/local/register', (req, res) => {
  console.log('BODY:', req.body); // SAFE

  if (!req.body || Object.keys(req.body).length === 0) {
    return res.status(400).json({ error: 'Request body missing' });
  }

  const { username, email, password } = req.body;

  if (!username || !email || !password) {
    return res.status(400).json({ error: 'All fields required' });
  }

  const hashedPassword = crypto
    .createHash('sha256')
    .update(password)
    .digest('hex');

  const query =
    'INSERT INTO user_tbl (username, email, password) VALUES (?, ?, ?)';

  db.query(query, [username, email, hashedPassword], (err) => {
    if (err) {
      console.error('Registration error:', err);
      return res.status(500).json({ error: 'Registration failed' });
    }

    res.status(201).json({ message: 'User registered successfully' });
  });
});



// ================= LOGIN =================
app.post('/api/auth/local', (req, res) => {

  if (!req.body) {
    return res.status(400).json({ error: 'Request body missing' });
  }

  const { identifier, password } = req.body;

  if (!identifier || !password) {
    return res.status(400).json({ error: 'All fields required' });
  }

  const hashedPassword = crypto
    .createHash('sha256')
    .update(password)
    .digest('hex');

  const query =
    'SELECT * FROM user_tbl WHERE (username = ? OR email = ?) AND password = ?';

  db.query(query, [identifier, identifier, hashedPassword], (err, results) => {
    if (err) {
      console.error('Login error:', err);
      return res.status(500).json({ error: 'Login failed' });
    }

    if (results.length === 0) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    res.json({ message: 'Login successful' });
  });
});



// Basic route
app.get('/', (req, res) => {
  res.send('Welcome to the User Authentication API');
});

// Start the server
app.listen(port, () => {
  console.log(`Server running at http://localhost:${port}/`);
});

