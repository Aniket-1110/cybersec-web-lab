const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const User = require('../models/User');

const JWT_SECRET = process.env.JWT_SECRET;
const JWT_EXPIRES_IN = '1h';
const SALT_ROUNDS = 12;
const SECURE_MODE = process.env.SECURE_MODE === 'true';

if (!JWT_SECRET) {
  // Fail fast at startup if secret is missing, to avoid weak auth.
  // This will surface as a thrown error when the module is loaded.
  throw new Error('JWT_SECRET is not set in environment variables.');
}

const sanitizeUser = (userDoc) => {
  if (!userDoc) return null;
  const { _id, username, email, role, createdAt, updatedAt } = userDoc;
  return { id: _id.toString(), username, email, role, createdAt, updatedAt };
};

exports.register = async (req, res, next) => {
  try {
    const { username, email, password } = req.body;

    if (!username || !email || !password) {
      return res.status(400).json({ message: 'Username, email, and password are required.' });
    }

    if (typeof password !== 'string' || password.length < 8) {
      return res.status(400).json({ message: 'Password must be at least 8 characters long.' });
    }

    const existingUser = await User.findOne({
      $or: [{ email: email.toLowerCase() }, { username }],
    }).lean();

    if (existingUser) {
      return res.status(409).json({ message: 'Username or email is already in use.' });
    }

    const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);

    const user = await User.create({
      username,
      email: email.toLowerCase(),
      password: passwordHash,
      // role defaults to "user" in the schema
    });

    return res.status(201).json({
      message: 'Registration successful.',
      user: sanitizeUser(user),
    });
  } catch (err) {
    // Do not leak internal error details.
    console.error('Registration error:', err);
    return res.status(500).json({ message: 'Unable to register user.' });
  }
};

exports.login = async (req, res, next) => {
  try {
    let user;

    if (SECURE_MODE) {
      // --- SECURE: Explicit field extraction, no injection risk ---
      const { email, password } = req.body;

      if (!email || !password || typeof email !== 'string' || typeof password !== 'string') {
        return res.status(400).json({ message: 'Email and password are required.' });
      }

      user = await User.findOne({ email: email.toLowerCase() });
    } else {
      // --- VULNERABILITY: NoSQL Injection (SECURE_MODE=false) ---
      // Passes entire req.body to findOne(). Attacker can send:
      //   { "email": { "$ne": null }, "password": { "$ne": null } }
      // to match the first user. MongoDB interprets $ne as "not equal", so this
      // matches any document. Enables user enumeration and query manipulation.
      user = await User.findOne(req.body);
    }

    // Use same generic message for invalid credentials to avoid user enumeration.
    const invalidCredsMessage = 'Invalid email or password.';

    if (!user) {
      return res.status(401).json({ message: invalidCredsMessage });
    }

    // SECURE: Always verify password with bcrypt.
    // VULNERABLE (SECURE_MODE=false): Skip password check when using injectable query.
    // With { "email": { "$ne": null }, "password": { "$ne": null } }, findOne returns a user
    // but password is not a string - we bypass to demonstrate full auth bypass.
    if (SECURE_MODE) {
      const passwordToCheck =
        typeof req.body.password === 'string' ? req.body.password : String(req.body.password || '');
      const passwordMatches = await bcrypt.compare(passwordToCheck, user.password);
      if (!passwordMatches) {
        return res.status(401).json({ message: invalidCredsMessage });
      }
    }

    const tokenPayload = {
      sub: user._id.toString(),
      role: user.role,
    };

    // --- VULNERABILITY: No JWT expiry (SECURE_MODE=false) ---
    // Tokens never expire; stolen tokens remain valid indefinitely.
    const signOptions = SECURE_MODE ? { expiresIn: JWT_EXPIRES_IN } : {};
    const token = jwt.sign(tokenPayload, JWT_SECRET, signOptions);

    return res.status(200).json({
      token,
      user: sanitizeUser(user),
    });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ message: 'Unable to log in.' });
  }
};

exports.logout = async (req, res, next) => {
  // Stateless JWT: logout is handled client-side by discarding the token.
  return res.status(200).json({ message: 'Logged out (token invalidation is client-side for JWT).' });
};
