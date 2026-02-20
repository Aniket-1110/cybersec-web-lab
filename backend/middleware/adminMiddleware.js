const { requireRole } = require('./authMiddleware');

// Middleware that allows access only to admin users.
// Usage: router.get('/admin-route', verifyToken, adminOnly, handler);

const adminOnly = requireRole('admin');

module.exports = adminOnly;

