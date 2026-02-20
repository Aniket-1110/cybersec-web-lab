const User = require('../models/User');

const sanitizeUser = (userDoc) => {
  if (!userDoc) return null;
  const { _id, username, email, role, createdAt, updatedAt } = userDoc;
  return { id: _id.toString(), username, email, role, createdAt, updatedAt };
};

// GET /api/admin/users
// Returns ALL users. Protected by admin middleware.
// VULNERABILITY (SECURE_MODE=false): authMiddleware trusts x-user-role header,
// allowing any authenticated user to spoof admin and access this endpoint.
exports.getAllUsers = async (req, res, next) => {
  try {
    const users = await User.find().select('-password').lean();
    const sanitized = users.map((u) => sanitizeUser(u));

    return res.status(200).json({ users: sanitized });
  } catch (err) {
    console.error('getAllUsers error:', err);
    return res.status(500).json({ message: 'Unable to fetch users.' });
  }
};
