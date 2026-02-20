const mongoose = require('mongoose');
const Post = require('../models/Post');

const SECURE_MODE = process.env.SECURE_MODE === 'true';

// Basic HTML escape for secure mode (mitigates XSS when content is rendered as HTML).
const escapeHtml = (str) => {
  if (str == null || typeof str !== 'string') return str;
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
};

const sanitizePost = (postDoc, escapeForXss = false) => {
  if (!postDoc) return null;
  const { _id, title, content, author, createdAt, updatedAt } = postDoc;
  return {
    id: _id.toString(),
    title: escapeForXss ? escapeHtml(title) : title,
    content: escapeForXss ? escapeHtml(content) : content,
    author,
    createdAt,
    updatedAt,
  };
};

// POST /api/posts
// Create a post with the logged-in user as author.
// VULNERABILITY (SECURE_MODE=false): XSS - allows raw HTML, stores without sanitization,
// returns raw content. When frontend renders without escaping, script injection occurs.
exports.createPost = async (req, res, next) => {
  try {
    if (!req.user || !req.user.id) {
      return res.status(401).json({ message: 'Not authenticated.' });
    }

    const { title, content } = req.body;

    if (!title || !content) {
      return res.status(400).json({ message: 'Title and content are required.' });
    }

    const post = await Post.create({
      title: SECURE_MODE ? escapeHtml(title) : title,
      content: SECURE_MODE ? escapeHtml(content) : content,
      author: req.user.id,
    });

    return res.status(201).json({
      post: sanitizePost(post, SECURE_MODE),
    });
  } catch (err) {
    console.error('createPost error:', err);
    return res.status(500).json({ message: 'Unable to create post.' });
  }
};

// GET /api/posts
// List all posts.
exports.getPosts = async (req, res, next) => {
  try {
    const posts = await Post.find().sort({ createdAt: -1 }).lean();
    const sanitized = posts.map((p) =>
      sanitizePost(p, SECURE_MODE)
    );

    return res.status(200).json({ posts: sanitized });
  } catch (err) {
    console.error('getPosts error:', err);
    return res.status(500).json({ message: 'Unable to fetch posts.' });
  }
};

// GET /api/posts/:id
// Fetch a single post.
exports.getPostById = async (req, res, next) => {
  try {
    const { id } = req.params;

    if (!mongoose.Types.ObjectId.isValid(id)) {
      return res.status(400).json({ message: 'Invalid post id.' });
    }

    const post = await Post.findById(id);
    if (!post) {
      return res.status(404).json({ message: 'Post not found.' });
    }

    return res.status(200).json({ post: sanitizePost(post, SECURE_MODE) });
  } catch (err) {
    console.error('getPostById error:', err);
    return res.status(500).json({ message: 'Unable to fetch post.' });
  }
};

// Keep update/delete as not implemented for now to avoid accidental exposure.
exports.updatePost = async (req, res, next) => {
  return res.status(501).json({ message: 'Post update not implemented in Phase 1.' });
};

exports.deletePost = async (req, res, next) => {
  return res.status(501).json({ message: 'Post deletion not implemented in Phase 1.' });
};
