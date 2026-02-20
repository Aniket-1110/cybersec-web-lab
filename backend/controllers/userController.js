const mongoose = require('mongoose');
const User = require('../models/User');

const SECURE_MODE = process.env.SECURE_MODE === 'true';

const sanitizeUser = (userDoc) => {
  if (!userDoc) return null;
  const { _id, username, email, role, createdAt, updatedAt } = userDoc;
  return { id: _id.toString(), username, email, role, createdAt, updatedAt };
};

// GET /api/users/me
// Returns the currently authenticated user's profile.
exports.getMe = async (req, res, next) => {
  try {
    if (!req.user || !req.user.id) {
      return res.status(401).json({ message: 'Not authenticated.' });
    }

    const user = await User.findById(req.user.id);
    if (!user) {
      return res.status(404).json({ message: 'User not found.' });
    }

    return res.status(200).json({ user: sanitizeUser(user) });
  } catch (err) {
    console.error('getMe error:', err);
    return res.status(500).json({ message: 'Unable to fetch profile.' });
  }
};

// GET /api/users/:id
// SECURE: Allows access only if same user OR admin.
// VULNERABILITY (SECURE_MODE=false): IDOR - no ownership check. Any authenticated user
// can access ANY user's profile by ID. Enables data disclosure (emails, usernames, etc).
exports.getUserById = async (req, res, next) => {
  try {
    const { id } = req.params;

    if (!req.user || !req.user.id) {
      return res.status(401).json({ message: 'Not authenticated.' });
    }

    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(400).json({ message: 'Invalid user id.' });
    }

    if (SECURE_MODE) {
      const isSelf = req.user.id === id;
      const isAdmin = req.user.role === 'admin';

      if (!isSelf && !isAdmin) {
        return res.status(403).json({ message: 'Forbidden: you may only access your own profile.' });
      }
    }

    const user = await User.findById(id);
    if (!user) {
      return res.status(404).json({ message: 'User not found.' });
    }

    return res.status(200).json({ user: sanitizeUser(user) });
  } catch (err) {
    console.error('getUserById error:', err);
    return res.status(500).json({ message: 'Unable to fetch user.' });
  }
};
