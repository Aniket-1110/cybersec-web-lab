# CyberSec Web Lab

A deliberately vulnerable full-stack web application built with Node.js and MongoDB that demonstrates common web security vulnerabilities, their exploitation, and secure remediation using a configurable `SECURE_MODE` toggle.

This project is designed as a **red-team / blue-team lab**, allowing the same codebase to run in both vulnerable and secure modes.

---

## Architecture

```
Client → Express API → MongoDB
              ↓
        SECURE_MODE
        (true / false)
```

- `SECURE_MODE=false` — Vulnerable lab mode
- `SECURE_MODE=true` — Hardened secure mode

---

## Tech Stack

### Backend
- Node.js
- Express
- MongoDB (Atlas)
- Mongoose
- JWT
- Multer
- dotenv
- CORS

### Frontend
- React (planned)

---

## Implemented Vulnerabilities

When `SECURE_MODE=false`, the following vulnerabilities are intentionally enabled:

| # | Vulnerability | Description |
|---|---------------|-------------|
| 1 | **Broken Authentication / Privilege Escalation** | Admin access via client-controlled header |
| 2 | **NoSQL Injection** | Login bypass via unsanitized query input |
| 3 | **Insecure Direct Object Reference (IDOR)** | Access other users' data by modifying ID parameter |
| 4 | **Stored Cross-Site Scripting (XSS)** | Unsanitized HTML stored and returned in API responses |
| 5 | **Unrestricted File Upload** | Arbitrary file upload without validation |

Detailed exploitation steps and pentest writeups are in the [`/writeups`](writeups/) directory.

---

## Secure Mode Verification

When `SECURE_MODE=true`, all vulnerabilities are mitigated:

| Vulnerability | Vulnerable Mode | Secure Mode |
|---------------|-----------------|-------------|
| Broken Auth | Exploitable | Blocked |
| Injection | Login bypass | Blocked |
| IDOR | Data exposure | Blocked |
| XSS | Stored script | Sanitized |
| File Upload | Arbitrary upload | Restricted |

---

## Project Structure

```
backend/
├── controllers/
├── routes/
├── models/
├── middleware/
├── uploads/
└── config/
frontend/
writeups/
```

---

## Setup Instructions

### 1. Clone the repository

```bash
git clone <repo-url>
cd cybersec-web-lab/backend
```

### 2. Install dependencies

```bash
npm install
```

### 3. Configure environment variables

Create a `.env` file in the `backend` directory:

```env
PORT=5000
MONGO_URI=<your-mongo-uri>
JWT_SECRET=<strong-secret>
SECURE_MODE=false
```

### 4. Run the server

```bash
npm run dev
```

### 5. Verify

```bash
GET /api/test
```

---

## Learning Goals

This lab demonstrates:

- Authentication and authorization (JWT, RBAC)
- NoSQL injection mechanics
- Access control failures (IDOR)
- Stored XSS
- File upload security
- Secure coding practices
- Red-team exploitation and blue-team remediation

---

## Author

**Aniket Choudhury**  
Cybersecurity & Full-Stack Development
