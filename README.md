# SecureCloud - Backend (Express + MongoDB)

This backend implements the SecureCloud MERN backend described in the project brief. It includes user registration/login with per-user encrypted keys, file upload/download with per-file encryption, and file sharing.

Quick start

1. Copy `.env.example` to `.env` and set `MONGO_URI` and `JWT_SECRET`.
2. Install dependencies and start server:

```powershell
cd backend
npm install
npm run dev
```

API highlights

- POST /api/auth/register { username, password }
- POST /api/auth/login { username, password } -> { token, masterKey, privateKey }
- GET /api/auth/me (Bearer token)
- POST /api/files/upload (multipart/form-data file + masterKey) (Bearer token)
- POST /api/files/download/:fileId (body: masterKey or privateKey) (Bearer token)
- POST /api/files/share { fileId, recipientUsername, masterKey } (Bearer token)

Notes

- For simplicity this implementation uses in-memory multer storage for uploads; for production use streaming and avoid loading large files into memory.
- On login the decrypted masterKey and privateKey are returned to the client as described in the brief. Keep them in memory in your React app.
