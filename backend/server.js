const dotenv = require('dotenv');
// Load environment variables from .env file as early as possible,
// before importing any local modules that rely on process.env.
dotenv.config();

const http = require('http');

const connectDB = require('./config/db');
const app = require('./app');

const PORT = process.env.PORT || 5000;

// Connect to MongoDB, then start server
const startServer = async () => {
  try {
    await connectDB();

    const server = http.createServer(app);

    server.listen(PORT, () => {
      console.log(`CyberSec Web Lab backend listening on port ${PORT}`);
      console.log(`Environment: ${process.env.NODE_ENV || 'development'}`);
      console.log(`Secure mode: ${process.env.SECURE_MODE || 'false'}`);
    });
  } catch (err) {
    console.error('Failed to start server:', err.message);
    process.exit(1);
  }
};

startServer();

