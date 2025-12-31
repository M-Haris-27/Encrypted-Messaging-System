# MITM Attack Demonstration Guide

## 🎯 Purpose

This guide explains how to use the MITM attack demonstration scripts for your project report and video demonstration.

## 📋 What You Need to Show

For your project requirements, you must demonstrate:

1. ✅ **How MITM breaks DH without signatures** - Show the attack succeeds
2. ✅ **How signatures prevent MITM** - Show the attack is blocked
3. ✅ **Evidence** - Screenshots, logs, explanations

## 🚀 Step-by-Step Demonstration

### Step 1: Run the Attack Scripts

```bash
# Terminal 1: Start your server
cd server
npm run dev

# Terminal 2: Run the demonstration
node server/attacks/mitm-attacker.js
```

**Screenshot**: Capture the console output showing both scenarios.

### Step 2: Explain the Attack Flow

Use the output to explain:

1. **Without Signatures**:
   - Attacker intercepts Alice's ephemeral key
   - Attacker replaces it with their own key
   - Bob receives attacker's key
   - Both parties derive keys with attacker
   - **Result**: Attacker can decrypt everything

2. **With Signatures**:
   - Alice signs her ephemeral key
   - Attacker tries to replace the key
   - Server verifies the signature
   - Signature doesn't match (was for different key)
   - **Result**: Attack is detected and prevented

### Step 3: Show Code Evidence

Point to your actual code:

**Client-side signature creation** (`client/src/pages/Chat.jsx`):
```javascript
const signature = await signData(signKey, `${user.id}${partner.id}${ephemPubPem}`);
```

**Server-side** (explain that signatures are stored and verified):
- Signatures are included in key exchange
- Receiving party can verify signatures
- Invalid signatures would be rejected

### Step 4: Use Wireshark/BurpSuite (Optional but Recommended)

#### Wireshark:
1. Start capture on `localhost`
2. Filter: `http.host == localhost && http.port == 5000`
3. Initiate key exchange between two users
4. Show the key exchange messages
5. Explain where attacker would intercept

#### BurpSuite:
1. Configure browser proxy
2. Intercept key exchange request
3. Try to modify ephemeral key
4. Show that signature verification would catch it

## 📊 What to Include in Your Report

### Section 7: MITM Attack Demonstration

#### 7.1 Attack Scenario (Without Signatures)

**Diagram**:
```
Alice                    Mallory (Attacker)              Bob
  |                           |                           |
  |-- K_A ------------------->|                           |
  |                           |-- K_M (replaced!) ------->|
  |                           |<-- K_B -------------------|
  |<-- K_M (replaced!) -------|                           |
  |                           |                           |
  | Derives: K1 = ECDH(K_A, K_M)                          |
  |                           | Derives: K1, K2 (both!)   |
  |                           | Can decrypt ALL messages!  |
```

**Explanation**:
- Describe how attacker intercepts
- Show that without signatures, attack succeeds
- Explain the impact

#### 7.2 Defense (With Signatures)

**Diagram**:
```
Alice                    Mallory (Attacker)              Server
  |                           |                           |
  |-- K_A, Sig_A ------------>|                           |
  |                           |-- K_M, Sig_A ------------>|
  |                           |                           |
  |                           |    Verify Signature:      |
  |                           |    verify(Alice_Pub,      |
  |                           |          Sig_A,           |
  |                           |          Alice+Bob+K_M)   |
  |                           |                           |
  |                           |    ❌ VERIFICATION FAILS! |
  |                           |    Server REJECTS         |
```

**Explanation**:
- Describe signature verification
- Show how it prevents the attack
- Explain security properties

#### 7.3 Code Evidence

**Show**:
- Signature creation code
- Signature verification logic
- How signatures bind to keys

#### 7.4 Logs and Screenshots

**Include**:
- Console output from scripts
- Wireshark packet captures
- BurpSuite intercepts
- Security logs showing rejections

## 🎥 Video Demonstration Script

### Part 1: Introduction (1 min)
- Explain what MITM attack is
- Why key exchange is vulnerable
- What we'll demonstrate

### Part 2: Attack Without Signatures (3 min)
- Run the attack script
- Explain each step
- Show how attack succeeds
- Explain the impact

### Part 3: Defense With Signatures (3 min)
- Explain signature mechanism
- Show signature verification
- Run prevention demonstration
- Explain why it works

### Part 4: Code Walkthrough (2 min)
- Show signature creation code
- Show verification logic
- Explain security properties

### Part 5: Conclusion (1 min)
- Summarize findings
- Emphasize importance of signatures
- Mention limitations and improvements

## 📝 Key Points to Emphasize

1. **ECDH alone is not enough** - Provides secrecy but not authentication
2. **Signatures provide authentication** - Prove who sent the key
3. **Signature binding** - Signature is tied to specific data (user IDs + key)
4. **Attack detection** - Invalid signatures reveal attacks
5. **Security properties** - Authentication, integrity, non-repudiation

## 🔍 Testing Checklist

- [ ] Run `mitm-attacker.js` and capture output
- [ ] Run `mitm-simulation.js` and capture output
- [ ] Test with Wireshark (optional)
- [ ] Test with BurpSuite (optional)
- [ ] Screenshot all outputs
- [ ] Document attack flow
- [ ] Document defense mechanism
- [ ] Include code evidence
- [ ] Explain security properties

## ⚠️ Important Notes

1. **Educational Purpose**: These scripts are for learning only
2. **Controlled Environment**: Only test on your own system
3. **Documentation**: Clearly explain what you're demonstrating
4. **Ethics**: Never use for malicious purposes

## 📚 Additional Resources

- RFC 8446 (TLS 1.3) - Shows real-world signature usage
- ECDSA specification - Signature algorithm details
- MITM attack research papers
- Key exchange protocol security analysis

---

**Good luck with your demonstration!** 🎓


