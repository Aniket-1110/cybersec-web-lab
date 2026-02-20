const express = require('express');
const postController = require('../controllers/postController');
const { verifyToken } = require('../middleware/authMiddleware');

const router = express.Router();

// POST /api/posts - create a post (authenticated)
router.post('/', verifyToken, postController.createPost);

// GET /api/posts - list all posts
router.get('/', postController.getPosts);

// GET /api/posts/:id - get single post
router.get('/:id', postController.getPostById);

// Keep update/delete routes as Phase 1 "not implemented" to avoid accidental behavior changes.
router.put('/:id', (req, res) =>
  res.status(501).json({ message: 'Post update not implemented in Phase 1.' })
);
router.delete('/:id', (req, res) =>
  res.status(501).json({ message: 'Post deletion not implemented in Phase 1.' })
);

module.exports = router;
