const express = require('express');
const adminController = require('../controllers/adminController');
const { verifyToken, requireRole } = require('../middleware/authMiddleware');

const router = express.Router();

// GET /api/admin/users - list all users (admin only)
// VULNERABILITY: When SECURE_MODE=false, authMiddleware trusts x-user-role header.
// Sending x-user-role: admin allows privilege escalation to admin access.
router.get('/users', verifyToken, requireRole('admin'), adminController.getAllUsers);

module.exports = router;
