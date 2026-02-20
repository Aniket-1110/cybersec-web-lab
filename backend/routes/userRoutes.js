const express = require('express');
const userController = require('../controllers/userController');
const { verifyToken } = require('../middleware/authMiddleware');

const router = express.Router();

// GET /api/users/me - current user's profile
router.get('/me', verifyToken, userController.getMe);

// GET /api/users/:id - same user or admin only
router.get('/:id', verifyToken, userController.getUserById);

module.exports = router;
