const jwt = require('jsonwebtoken');
const User = require('../models/User');

const JWT_SECRET = process.env.JWT_SECRET;
const SECURE_MODE = process.env.SECURE_MODE === 'true';

if (!JWT_SECRET) {
  throw new Error('JWT_SECRET is not set in environment variables.');
}

// Extracts and verifies JWT from Authorization header.
exports.verifyToken = async (req, res, next) => {
  try {
    // --- VULNERABILITY: Full Auth Bypass (SECURE_MODE=false) ---
    // When x-user-role: admin is sent, skip JWT verification entirely.
    // Allows unauthenticated access to admin endpoints with just the header.
    if (!SECURE_MODE && req.headers['x-user-role'] === 'admin') {
      req.user = { id: 'bypass', username: 'attacker', email: '', role: 'admin' };
      return next();
    }

    const authHeader = req.headers.authorization || req.headers.Authorization;

    if (!authHeader || typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ message: 'Authorization token missing or malformed.' });
    }

    const token = authHeader.substring(7).trim();
    if (!token) {
      return res.status(401).json({ message: 'Authorization token missing.' });
    }

    let decoded;
    try {
      decoded = jwt.verify(token, JWT_SECRET);
    } catch (err) {
      return res.status(401).json({ message: 'Invalid or expired token.' });
    }

    // Optional: fetch user from DB to ensure still exists and get fresh role.
    const user = await User.findById(decoded.sub).select('-password');
    if (!user) {
      return res.status(401).json({ message: 'User associated with token no longer exists.' });
    }

    req.user = {
      id: user._id.toString(),
      username: user.username,
      email: user.email,
      role: user.role,
    };

    // --- VULNERABILITY: Broken Authentication / Privilege Escalation (SECURE_MODE=false) ---
    // Trusts client-provided x-user-role header. If attacker sends x-user-role: admin,
    // they can bypass role checks and access admin-only endpoints (e.g. GET /api/admin/users).
    if (!SECURE_MODE && req.headers['x-user-role'] === 'admin') {
      req.user.role = 'admin';
    }

    next();
  } catch (err) {
    console.error('Auth middleware error:', err);
    return res.status(500).json({ message: 'Authentication failed.' });
  }
};

// Generic role-based middleware (not limited to admin).
exports.requireRole = (role) => {
  return (req, res, next) => {
    if (!req.user || req.user.role !== role) {
      return res.status(403).json({ message: 'Forbidden: insufficient permissions.' });
    }
    next();
  };
};
