const express = require('express');
const authController = require('../controllers/authController');

const router = express.Router();

// TODO: Wire up auth routes in later phases (e.g., /register, /login, /logout).

router.post('/register', authController.register);
router.post('/login', authController.login);
router.post('/logout', authController.logout);

module.exports = router;

