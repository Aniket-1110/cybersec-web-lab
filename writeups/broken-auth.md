# Broken Authentication

## Summary
The application trusts the client-provided `x-user-role` header when `SECURE_MODE=false`. Sending `x-user-role: admin` either bypasses JWT verification entirely (unauthenticated access to admin endpoints) or elevates an authenticated user's role to admin. Additionally, issued JWTs have no expiration, making stolen tokens valid indefinitely.

## Endpoint
- `GET /api/admin/users` (primary exploitation target)
- All routes protected by `verifyToken` and `requireRole('admin')` are affected

## Vulnerable Code
**authMiddleware.js (full auth bypass):**

```javascript
// --- VULNERABILITY: Full Auth Bypass (SECURE_MODE=false) ---
// When x-user-role: admin is sent, skip JWT verification entirely.
// Allows unauthenticated access to admin endpoints with just the header.
if (!SECURE_MODE && req.headers['x-user-role'] === 'admin') {
  req.user = { id: 'bypass', username: 'attacker', email: '', role: 'admin' };
  return next();
}
```

**authMiddleware.js (privilege escalation):**

```javascript
// --- VULNERABILITY: Broken Authentication / Privilege Escalation (SECURE_MODE=false) ---
// Trusts client-provided x-user-role header. If attacker sends x-user-role: admin,
// they can bypass role checks and access admin-only endpoints (e.g. GET /api/admin/users).
if (!SECURE_MODE && req.headers['x-user-role'] === 'admin') {
  req.user.role = 'admin';
}
```

**authController.js (no JWT expiry):**

```javascript
// --- VULNERABILITY: No JWT expiry (SECURE_MODE=false) ---
// Tokens never expire; stolen tokens remain valid indefinitely.
const signOptions = SECURE_MODE ? { expiresIn: JWT_EXPIRES_IN } : {};
const token = jwt.sign(tokenPayload, JWT_SECRET, signOptions);
```

## Exploitation Steps
1. Ensure `SECURE_MODE=false` in the backend environment.
2. **Full auth bypass**: Send a request to `GET /api/admin/users` with header `x-user-role: admin` and no `Authorization` header. The request is accepted and returns all users.
3. **Privilege escalation**: Register a normal user, obtain a valid JWT, then call `GET /api/admin/users` with both `Authorization: Bearer <token>` and `x-user-role: admin`. The server overrides the decoded role and grants admin access.
4. **Token theft impact**: If an attacker obtains a valid JWT (e.g., via XSS or MITM), the token remains valid permanently; there is no expiry to limit the window of abuse.

## Payload
**Header payload (full bypass):**
```
x-user-role: admin
```

**Header payload (privilege escalation):**
```
Authorization: Bearer <valid_jwt_token>
x-user-role: admin
```

## Result
- With full bypass: Unauthenticated access to `GET /api/admin/users` returns the list of all registered users (emails, usernames, roles).
- With privilege escalation: Any authenticated user can access admin-only endpoints and enumerate all users.
- JWT without expiry: Stolen tokens remain usable indefinitely.

## Impact
- Unauthenticated attackers can access administrative functionality and enumerate all users.
- Authenticated users can escalate privileges to admin without legitimate elevation.
- Stolen tokens provide long-term access until manually revoked (no built-in expiry).
- Confidential user data (emails, usernames, roles) is exposed.

## Root Cause
The middleware trusts user-controlled input (`req.headers['x-user-role']`) when `SECURE_MODE=false`. Role and identity are derived from HTTP headers instead of cryptographically verified JWTs, enabling impersonation and bypass of authentication and authorization checks.

## Secure Mode Fix
When `SECURE_MODE=true`, both bypass paths are disabled. JWT verification is always performed, and the role is taken from the decoded token, not from headers.

**Secure behavior:**
- The `x-user-role` checks are wrapped in `if (!SECURE_MODE)` and are never executed.
- JWT is verified; `req.user` is populated from the database using `decoded.sub`.
- `jwt.sign()` is called with `{ expiresIn: JWT_EXPIRES_IN }`, so tokens expire after 1 hour.

```javascript
// SECURE_MODE=true: No bypass; JWT verified; role from token/DB.
if (!SECURE_MODE && req.headers['x-user-role'] === 'admin') {
  req.user = { id: 'bypass', username: 'attacker', email: '', role: 'admin' };
  return next();
}
// ... normal JWT verification path executes ...
```

## CWE Mapping
- **CWE-287**: Improper Authentication
- **CWE-306**: Missing Authentication for Critical Function
- **CWE-284**: Improper Access Control
- **CWE-613**: Insufficient Session Expiration
