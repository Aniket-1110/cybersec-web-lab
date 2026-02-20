# Unrestricted File Upload

## Summary
When `SECURE_MODE=false`, the upload endpoint accepts any file type, does not enforce extension allowlisting, and stores files with the original client-provided filename. Attackers can upload executable scripts (e.g., `.html`, `.js`, `.php`), use path traversal in filenames, and deliver malicious content via the statically served `/uploads` directory.

## Endpoint
`POST /api/upload`

## Vulnerable Code
**uploadRoutes.js:**

```javascript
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
```

**app.js (uploads served statically):**
```javascript
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));
```

## Exploitation Steps
1. Ensure `SECURE_MODE=false` in the backend environment.
2. Obtain a valid JWT (register and log in).
3. Create a malicious file (e.g., `xss.html` containing `<script>alert(1)</script>`).
4. Send `POST /api/upload` with `Authorization: Bearer <token>` and `Content-Type: multipart/form-data`.
5. Use form field name `file` and attach the malicious file.
6. The server saves the file with the original filename in the `uploads` directory.
7. The file is served at `GET /uploads/<filename>`. If the file is HTML, the browser executes embedded scripts.
8. For path traversal, use a filename such as `../xss.html`; behavior depends on multer and path resolution.

## Payload
**Multipart form data:**
- Field name: `file`
- Filename: `xss.html` (or `malicious.js`, `shell.php`, etc.)
- Content: `<script>alert(document.domain)</script>`

**cURL example:**
```bash
curl -X POST http://localhost:3000/api/upload \
  -H "Authorization: Bearer <valid_jwt>" \
  -F "file=@xss.html"
```

**Path traversal attempt:**
- Filename: `../../../tmp/xss.html`

## Result
- The file is stored in `backend/uploads/` with the client-provided filename.
- The response includes the path: `"/uploads/xss.html"`.
- Visiting `http://<host>/uploads/xss.html` returns the file; if it is HTML, the browser executes any inline script.
- Enables stored XSS via uploaded HTML, potential RCE if server executes scripts (e.g., PHP), or malware distribution.


## Impact
- Stored XSS when HTML files are uploaded and served with executable content.
- Potential remote code execution if the server interprets uploaded scripts (e.g., `.php`, `.jsp`).
- Malware distribution: users may be tricked into downloading and executing malicious files.
- Path traversal can overwrite or expose files outside the intended upload directory.
- Large file uploads (up to 50MB in vulnerable mode) enable resource exhaustion.

## Root Cause
When `SECURE_MODE=false`, the multer configuration uses `vulnerableStorage`, which keeps the client's original filename and does not sanitize it. The `fileFilter` only runs in secure mode, so all file types are accepted. There is no validation of content type, extension, or path components.

## Secure Mode Fix
When `SECURE_MODE=true`, the application uses strict controls:

```javascript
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

// ...
fileFilter: (req, file, cb) => {
  if (SECURE_MODE) {
    const ext = path.extname(file.originalname || '').toLowerCase();
    if (!ALLOWED_EXTENSIONS.includes(ext)) {
      return cb(new Error('File type not allowed.'), false);
    }
  }
  cb(null, true);
},
```

- Extension allowlist restricts uploads to safe types (images, PDF).
- Filenames are replaced with random names including only the sanitized extension.
- File size is limited to 5MB.

## CWE Mapping
- **CWE-434**: Unrestricted Upload of File with Dangerous Type
- **CWE-22**: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')
- **CWE-400**: Uncontrolled Resource Consumption
