# Secure End-to-End Encrypted Messaging System
A fully functional, real-time, end-to-end encrypted chat application with file sharing, digital signatures, replay protection, and complete security audit logging.


---

### Features Implemented

| Feature                          | Status | Proof |
|----------------------------------|--------|-------|
| Hybrid cryptography (ECDH + ECDSA + AES-GCM) | Done | P-384 curves |
| Custom signed key exchange protocol | Done | ECDH + ECDSA signature + timestamp |
| Digital signatures with timestamp check | Done | Prevents MITM |
| Replay attack protection (seq + timestamp) | Done | Full verification + logging |
| AES-256-GCM with random IV + auth tag | Done | Every message & file chunk |
| Encrypted file sharing (chunked) | Done | Client-side encryption |
| Private keys never leave browser | Done | IndexedDB + non-exportable |
| Full security logging (all 6 types) | Done | `logSecurityEvent()` + IndexedDB |
| MITM & Replay attack demos ready | Done | Just modify packet → blocked + logged |

---

### Tech Stack

- **Frontend**: React.js + Vite + Web Crypto API + IndexedDB
- **Backend**: Node.js + Express + MongoDB + Socket.IO
- **Cryptography**: Raw Web Crypto API (no CryptoJS, Libsodium, etc.)
- **Authentication**: JWT + bcrypt

---

### Project Structure

```
SecureComm/
├── client/
│   ├── src/
│   │   ├── contexts/          # AuthContext.jsx
│   │   ├── hooks/
│   │   ├── lib/               # api.js, crypto.js, storage.js, utils.js
│   │   ├── pages/             # Auth.jsx, Chat.jsx, NotFound.jsx
│   │   ├── App.jsx
│   │   ├── main.jsx
│   │   └── index.css
│   ├── .gitignore
│   ├── components.json
│   ├── tailwind.config.js
│   ├── vite.config.ts
│   └── package.json
│
├── server/
│   ├── controllers/           # authController.js, fileController.js, etc.
│   ├── middleware/            # auth.js, socketAuth.js
│   ├── models/                # User.js, Message.js, FileChunk.js, KeyExchange.js
│   ├── routes/                # auth.js, messages.js, files.js, users.js
│   ├── sockets/               # index.js
│   ├── utils/                 # logger.js
│   ├── logs/                  # combined.log, error.log
│   ├── .env
|   ├── .gitignore
│   ├── server.js
│   └── package.json
│
└── README.md
```

---

### Setup Instructions

#### 1. Start the Backend
```bash
cd server
npm install
npm run dev
```
Server runs at: `http://localhost:5000`

#### 2. Start the Frontend
```bash
cd client
npm install
npm run dev
```
Open: `http://localhost:5173` (or shown URL)

---

### How to Use

1. **Register** two different users (e.g., `alice` and `bob`)
2. **Login** with each in separate browser tabs/windows
3. Click on a user → **automatic signed key exchange**
4. Send messages → **real-time E2EE**
5. Upload files → **encrypted chunk-by-chunk**
6. Open **Security Logs** (shield icon) → see all events

---

### Attack Demonstrations

#### MITM Attack Demo
1. Use **Burp Suite** or **mitmproxy**
2. Intercept `key-exchange` packet
3. Modify `ephemeralPub` or `signature`
Result: `invalid_signature` logged → connection refused

#### Replay Attack Demo
1. Copy a previous `new-message` packet
2. Resend it using Burp Repeater
Result: `replay_detected` logged → message dropped


---

### Security Logs Include

- `key_exchange_init`, `key_exchange_complete`
- `invalid_signature`, `replay_detected`
- `decrypt_failed`, `message_sent/received`
- `file_upload`, `auth_attempt`

All stored in IndexedDB → exportable for report
