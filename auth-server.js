import express from 'express';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import jwt from 'jsonwebtoken';

const app = express();
const PORT = process.env.PORT || 3003;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-key';

app.use(cors({
  origin: function (origin, callback) {
    const allowedOrigins = [
      'http://localhost:3000',
      'http://localhost:5173',
      'https://divasecretworld.net',
      'https://www.divasecretworld.net',           // ADD THIS
      'https://semantq-sites-diva.onrender.com',
      'https://www.semantq-sites-diva.onrender.com' // ADD THIS
    ];
    
    // Allow requests with no origin (like mobile apps, curl, Postman)
    if (!origin) {
      return callback(null, true);
    }
    
    // Check exact match first
    if (allowedOrigins.includes(origin)) {
      return callback(null, true);
    }
    
    // Optional: Allow subdomains dynamically
    // This allows any subdomain of divasecretworld.net
    const allowedPatterns = [
      /^https:\/\/(.+\.)?divasecretworld\.net$/,
      /^https:\/\/(.+\.)?semantq-sites-diva\.onrender\.com$/
    ];
    
    for (const pattern of allowedPatterns) {
      if (pattern.test(origin)) {
        return callback(null, true);
      }
    }
    
    console.log(`CORS blocked: ${origin} not in allowed origins`);
    callback(new Error('Not allowed by CORS'));
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'Cookie', 'Origin']
}));

app.use(express.json());
app.use(cookieParser());

// Cookie configuration for cross-domain
const getCookieOptions = () => ({
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production', // true for HTTPS
  sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'lax',
  maxAge: 24 * 60 * 60 * 1000, // 24 hours
  path: '/',
  // DO NOT set domain - let browser handle it
});

// Simulated user database
const users = [
  { id: 1, email: 'test@example.com', password: 'password123', name: 'Test User', access_level: 3 }
];

// 1. Login endpoint
app.post('/login', (req, res) => {
  const { email, password } = req.body;
  
  console.log('Login attempt for:', email);
  console.log('Origin:', req.headers.origin);
  console.log('Request headers:', req.headers);

  // Simple validation
  const user = users.find(u => u.email === email && u.password === password);
  
  if (!user) {
    return res.status(401).json({ success: false, message: 'Invalid credentials' });
  }

  // Create JWT token
  const token = jwt.sign(
    { userId: user.id, email: user.email, access_level: user.access_level },
    JWT_SECRET,
    { expiresIn: '24h' }
  );

  console.log('Generated token:', token);
  console.log('Setting cookie with options:', getCookieOptions());

  // Set cookie
  res.cookie('auth_token', token, getCookieOptions());

  // Return user data (excluding password)
  const { password: _, ...userWithoutPassword } = user;
  
  res.json({
    success: true,
    message: 'Login successful',
    user: userWithoutPassword
  });
});

// 2. Validate session endpoint
app.get('/validate', (req, res) => {
  console.log('Validate session called');
  console.log('Cookies received:', req.cookies);
  console.log('Origin:', req.headers.origin);
  console.log('Cookie header present:', !!req.headers.cookie);

  const token = req.cookies.auth_token;
  
  if (!token) {
    console.log('No auth_token cookie found');
    return res.status(401).json({ success: false, message: 'No session' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    console.log('Token valid for user:', decoded.email);
    
    res.json({ 
      success: true, 
      message: 'Session valid',
      user: decoded 
    });
  } catch (error) {
    console.log('Token invalid:', error.message);
    res.status(401).json({ success: false, message: 'Invalid session' });
  }
});

// 3. Logout endpoint
app.post('/logout', (req, res) => {
  res.cookie('auth_token', '', { 
    httpOnly: true, 
    secure: process.env.NODE_ENV === 'production',
    sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'lax',
    expires: new Date(0),
    path: '/' 
  });
  
  res.json({ success: true, message: 'Logged out' });
});

// 4. Protected endpoint example
app.get('/dashboard', (req, res) => {
  const token = req.cookies.auth_token;
  
  if (!token) {
    return res.status(401).json({ success: false, message: 'Unauthorized' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    res.json({ 
      success: true, 
      message: 'Welcome to dashboard',
      user: decoded 
    });
  } catch (error) {
    res.status(401).json({ success: false, message: 'Unauthorized' });
  }
});

// 5. Debug endpoint
app.get('/debug', (req, res) => {
  res.json({
    cookies: req.cookies,
    headers: {
      origin: req.headers.origin,
      cookie: req.headers.cookie ? 'present' : 'missing',
      'user-agent': req.headers['user-agent']
    },
    environment: process.env.NODE_ENV || 'development'
  });
});

app.listen(PORT, () => {
  console.log(`Auth server running on port ${PORT}`);
  console.log(`CORS enabled for cross-domain requests`);
});