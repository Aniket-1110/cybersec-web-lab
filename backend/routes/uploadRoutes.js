const express = require('express');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

const { verifyToken } = require('../middleware/authMiddleware');

const router = express.Router();
const SECURE_MODE = process.env.SECURE_MODE === 'true';

// Ensure uploads directory exists
const uploadsDir = path.join(__dirname, '..', 'uploads');
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir, { recursive: true });
}

// SECURE: Whitelist extensions, sanitize filename, strict size limit.
const ALLOWED_EXTENSIONS = ['.jpg', '.jpeg', '.png', '.gif', '.pdf'];
const MAX_FILE_SIZE = 5 * 1024 * 1024; // 5MB

const secureStorage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadsDir),
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase();
    const safeName = `upload-${Date.now()}-${Math.random().toString(36).slice(2)}${ext}`;
    cb(null, safeName);
  },
});

// --- VULNERABILITY: Unsafe File Upload (SECURE_MODE=false) ---
// Allows ANY file type, no size limit, no validation. Files saved with original
// filename. Enables: malicious file upload (exe, script), path traversal.
const vulnerableStorage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadsDir),
  filename: (req, file, cb) => {
    const name = file.originalname || `upload-${Date.now()}`;
    cb(null, name);
  },
});

const upload = multer({
  storage: SECURE_MODE ? secureStorage : vulnerableStorage,
  limits: { fileSize: SECURE_MODE ? MAX_FILE_SIZE : 50 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    if (SECURE_MODE) {
      const ext = path.extname(file.originalname || '').toLowerCase();
      if (!ALLOWED_EXTENSIONS.includes(ext)) {
        return cb(new Error('File type not allowed.'), false);
      }
    }
    cb(null, true);
  },
});

// POST /api/upload - authenticated file upload
router.post('/upload', verifyToken, (req, res, next) => {
  upload.single('file')(req, res, (err) => {
    if (err instanceof multer.MulterError) {
      return res.status(400).json({ message: err.code === 'LIMIT_FILE_SIZE' ? 'File too large.' : 'Upload error.' });
    }
    if (err) {
      return res.status(400).json({ message: err.message || 'Upload rejected.' });
    }
    next();
  });
}, (req, res) => {
  if (!req.file) {
    return res.status(400).json({ message: 'No file uploaded. Use field name "file".' });
  }

  return res.status(201).json({
    message: 'File uploaded.',
    file: {
      filename: req.file.filename,
      path: `/uploads/${req.file.filename}`,
      size: req.file.size,
    },
  });
});

module.exports = router;
