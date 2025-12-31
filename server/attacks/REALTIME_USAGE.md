# Real-Time MITM Detector - Usage Guide

## 🎯 What It Does

The `mitm-detector.js` script **monitors your running application in real-time** and detects:
- ✅ Key exchanges with missing/invalid signatures (MITM vulnerability)
- ✅ Replay attacks (duplicate sequence numbers)
- ✅ Security vulnerabilities as they happen
- ✅ Real-time activity in your chat application

## 🚀 How to Use

### Step 1: Start Your Server
```bash
cd server
npm run dev
```

### Step 2: Start the Detector (in a separate terminal)
```bash
cd server
node attacks/mitm-detector.js
```

### Step 3: Use Your Chat App
- Open your chat application in browser
- Register/login users
- Start key exchanges
- Send messages
- **The detector will show real-time alerts!**

## 📊 What You'll See

### Normal Operation (Secure):
```
[10:30:15] 🔍 NEW KEY EXCHANGE DETECTED
   Exchange ID: 507f1f77bcf86cd799439011
   Initiator: alice
   Receiver: bob
   Status: pending
   ✅ Signature validation passed
   ✅ Exchange appears secure
```

### Vulnerability Detected:
```
[10:30:20] 🚨 MITM ATTACK DETECTED! 🚨
   ⚠️  Key exchange has invalid or missing signature
   ⚠️  This exchange is VULNERABLE to MITM attacks!
   ⚠️  Recommendation: Reject this key exchange
```

### Replay Attack:
```
[10:30:25] 🚨 REPLAY ATTACK DETECTED! 🚨
   ⚠️  Duplicate sequence number detected
   From: alice
   To: bob
   Current Sequence: 5
   Last Sequence: 5
   ⚠️  This message may be a replay attack!
```

## 📝 For Your Report

1. **Screenshot the detector output** showing:
   - Normal secure exchanges
   - Vulnerability detections
   - Real-time monitoring

2. **Show it working** while you:
   - Perform key exchanges
   - Send messages
   - Demonstrate the system

3. **Explain**:
   - How the detector identifies vulnerabilities
   - What makes an exchange vulnerable
   - How signatures prevent attacks

## ⚠️ Important

- The detector monitors the **actual database**
- It shows **real vulnerabilities** in your system
- Use it to verify your security implementation
- Fix any vulnerabilities it detects!

---

**This is a real-time security monitoring tool, not a demonstration script!**


