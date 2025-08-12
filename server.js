const express = require('express');
const session = require('express-session');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const path = require('path');

const app = express();
const PORT = 3000;

// Database setup
const db = new sqlite3.Database('./course.db');

// Initialize database tables
db.serialize(() => {
  // Users table
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT DEFAULT 'user'
  )`);

  // Course table
  db.run(`CREATE TABLE IF NOT EXISTS course (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    video_url TEXT NOT NULL
  )`);

  // Insert default admin user (admin@example.com / admin123)
  const adminPassword = bcrypt.hashSync('admin123', 10);
  db.run(`INSERT OR IGNORE INTO users (email, password, role) VALUES (?, ?, ?)`, 
    ['admin@example.com', adminPassword, 'admin']);

  // Insert default user (user@example.com / user123)
  const userPassword = bcrypt.hashSync('user123', 10);
  db.run(`INSERT OR IGNORE INTO users (email, password, role) VALUES (?, ?, ?)`, 
    ['user@example.com', userPassword, 'user']);

  // Insert default course
  db.run(`INSERT OR IGNORE INTO course (title, description, video_url) VALUES (?, ?, ?)`, 
    ['Introduction to Web Development', 
     'Learn the basics of HTML, CSS, and JavaScript in this comprehensive course.',
     'https://www.youtube.com/embed/UB1O30fR-EE']);
});

// Middleware
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));
app.use(session({
  secret: 'course-website-secret-key',
  resave: false,
  saveUninitialized: false,
  cookie: { secure: false, maxAge: 24 * 60 * 60 * 1000 } // 24 hours
}));

// Authentication middleware
const requireAuth = (req, res, next) => {
  if (req.session.userId) {
    next();
  } else {
    res.redirect('/login.html');
  }
};

const requireAdmin = (req, res, next) => {
  if (req.session.userId && req.session.role === 'admin') {
    next();
  } else {
    res.status(403).json({ error: 'Admin access required' });
  }
};

// Routes
app.get('/', (req, res) => {
  if (req.session.userId) {
    res.redirect('/course.html');
  } else {
    res.redirect('/login.html');
  }
});

// Login endpoint
app.post('/api/login', (req, res) => {
  const { email, password } = req.body;

  db.get('SELECT * FROM users WHERE email = ?', [email], (err, user) => {
    if (err) {
      return res.status(500).json({ error: 'Database error' });
    }

    if (!user || !bcrypt.compareSync(password, user.password)) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    req.session.userId = user.id;
    req.session.email = user.email;
    req.session.role = user.role;

    res.json({ 
      success: true, 
      role: user.role,
      redirectUrl: user.role === 'admin' ? '/admin.html' : '/course.html'
    });
  });
});

// Logout endpoint
app.post('/api/logout', (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      return res.status(500).json({ error: 'Could not log out' });
    }
    res.json({ success: true });
  });
});

// Get course data
app.get('/api/course', requireAuth, (req, res) => {
  db.get('SELECT * FROM course ORDER BY id DESC LIMIT 1', (err, course) => {
    if (err) {
      return res.status(500).json({ error: 'Database error' });
    }
    res.json(course || {});
  });
});

// Admin: Get all users
app.get('/api/admin/users', requireAdmin, (req, res) => {
  db.all('SELECT id, email, role FROM users', (err, users) => {
    if (err) {
      return res.status(500).json({ error: 'Database error' });
    }
    res.json(users);
  });
});

// Admin: Add user
app.post('/api/admin/users', requireAdmin, (req, res) => {
  const { email, password, role = 'user' } = req.body;
  const hashedPassword = bcrypt.hashSync(password, 10);

  db.run('INSERT INTO users (email, password, role) VALUES (?, ?, ?)', 
    [email, hashedPassword, role], function(err) {
    if (err) {
      return res.status(400).json({ error: 'Email already exists' });
    }
    res.json({ success: true, id: this.lastID });
  });
});

// Admin: Update user
app.put('/api/admin/users/:id', requireAdmin, (req, res) => {
  const { id } = req.params;
  const { email, password, role } = req.body;
  
  let query = 'UPDATE users SET email = ?, role = ?';
  let params = [email, role];
  
  if (password) {
    query += ', password = ?';
    params.push(bcrypt.hashSync(password, 10));
  }
  
  query += ' WHERE id = ?';
  params.push(id);

  db.run(query, params, function(err) {
    if (err) {
      return res.status(400).json({ error: 'Update failed' });
    }
    res.json({ success: true });
  });
});

// Admin: Delete user
app.delete('/api/admin/users/:id', requireAdmin, (req, res) => {
  const { id } = req.params;
  
  db.run('DELETE FROM users WHERE id = ?', [id], function(err) {
    if (err) {
      return res.status(500).json({ error: 'Delete failed' });
    }
    res.json({ success: true });
  });
});

// Admin: Update course
app.put('/api/admin/course', requireAdmin, (req, res) => {
  const { title, description, video_url } = req.body;

  db.run('UPDATE course SET title = ?, description = ?, video_url = ? WHERE id = 1', 
    [title, description, video_url], function(err) {
    if (err) {
      return res.status(500).json({ error: 'Update failed' });
    }
    res.json({ success: true });
  });
});

// Check auth status
app.get('/api/auth/status', (req, res) => {
  res.json({
    authenticated: !!req.session.userId,
    role: req.session.role || null
  });
});

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});