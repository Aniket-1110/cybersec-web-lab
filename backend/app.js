const express = require('express');
const cors = require('cors');

const path = require('path');

const authRoutes = require('./routes/authRoutes');
const userRoutes = require('./routes/userRoutes');
const postRoutes = require('./routes/postRoutes');
const adminRoutes = require('./routes/adminRoutes');
const uploadRoutes = require('./routes/uploadRoutes');

const app = express();

// Core middleware
app.use(express.json());
app.use(cors());

// Serve uploaded files statically (for Phase 2 file upload lab)
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// Health check / base test route
app.get('/api/test', (req, res) => {
  res.json({
    status: 'ok',
    message: 'CyberSec Web Lab API is running (Phase 0 scaffolding only)',
  });
});

// API route mounting (handlers are stubs for now)
app.use('/api/auth', authRoutes);
app.use('/api/users', userRoutes);
app.use('/api/posts', postRoutes);
app.use('/api/admin', adminRoutes);
app.use('/api', uploadRoutes);

module.exports = app;


