# MITM Attack Demonstration Scripts

This directory contains scripts to demonstrate Man-in-the-Middle (MITM) attacks on the key exchange protocol and how digital signatures prevent them.

## 📋 Overview

These scripts demonstrate:
1. **How MITM attacks work** - Attacker intercepts and modifies key exchange messages
2. **Why ECDH alone is vulnerable** - Without authentication, attacker can replace keys
3. **How signatures prevent MITM** - Digital signatures authenticate the key exchange participants

## 🎯 Purpose

These scripts are for **educational and demonstration purposes only** to:
- Show security vulnerabilities in key exchange protocols
- Demonstrate the importance of authentication
- Provide evidence for your project report
- Help understand cryptographic security principles

## 📁 Files

### `mitm-attacker.js`
Comprehensive demonstration script that:
- Shows MITM attack without signatures (vulnerable scenario)
- Shows MITM attack with signatures (prevented scenario)
- Explains signature verification process
- Provides detailed attack analysis

### `mitm-simulation.js`
Practical simulation that:
- Simulates network interception
- Shows step-by-step attack flow
- Demonstrates code-level differences
- Provides visual attack diagrams

## 🚀 Usage

### Prerequisites
1. Make sure your server is running:
   ```bash
   cd server
   npm run dev
   ```

2. Install dependencies (if needed):
   ```bash
   npm install axios
   ```

### Running the Scripts

#### Option 1: Full Demonstration
```bash
node server/attacks/mitm-attacker.js
```

#### Option 2: Practical Simulation
```bash
node server/attacks/mitm-simulation.js
```

## 📊 What the Scripts Demonstrate

### Scenario 1: Attack WITHOUT Signatures ❌

```
Alice                    Mallory (Attacker)              Bob
  |                           |                           |
  |-- K_A, Sig_A ------------>|                           |
  |                           |-- K_M (replaced!) ------->|
  |                           |<-- K_B -------------------|
  |<-- K_M (replaced!) -------|                           |
  |                           |                           |
  | Derives: K1 = ECDH(K_A, K_M)                          |
  |                           | Derives: K1, K2 (both!)   |
  |                           |                           |
  |                           | Can decrypt ALL messages! |
```

**Result**: Attack succeeds - Attacker can decrypt all messages

### Scenario 2: Attack WITH Signatures ✅

```
Alice                    Mallory (Attacker)              Server
  |                           |                           |
  |-- K_A, Sig_A ------------>|                           |
  |                           |-- K_M, Sig_A ------------>|
  |                           |                           |
  |                           |    Verify Signature:       |
  |                           |    verify(Alice_Pub,      |
  |                           |          Sig_A,           |
  |                           |          Alice+Bob+K_M)   |
  |                           |                           |
  |                           |    ❌ VERIFICATION FAILS! |
  |                           |    (Sig_A was for K_A)    |
  |                           |                           |
  |                           |    Server REJECTS         |
```

**Result**: Attack prevented - Signature verification fails

## 🔐 How Signatures Prevent MITM

1. **Signature Creation**:
   ```
   Sig_A = sign(Alice_PrivateKey, Alice_ID + Bob_ID + K_A)
   ```

2. **Signature Verification**:
   ```
   isValid = verify(Alice_PublicKey, Sig_A, Alice_ID + Bob_ID + K_A)
   ```

3. **Attack Detection**:
   - Attacker replaces `K_A` with `K_M`
   - Signature `Sig_A` was created for `K_A`, not `K_M`
   - Verification fails: `verify(Alice_Pub, Sig_A, ...K_M)` = false
   - Server rejects the key exchange

## 📝 For Your Project Report

### Screenshots to Include:
1. Console output from running the scripts
2. Attack flow diagrams (shown in script output)
3. Code comparison (vulnerable vs secure)

### Sections to Document:

1. **Attack Scenario**:
   - How attacker intercepts traffic
   - How attacker replaces ephemeral keys
   - Impact of successful attack

2. **Defense Mechanism**:
   - How digital signatures work
   - Signature verification process
   - Why signatures prevent MITM

3. **Code Evidence**:
   - Show signature generation code
   - Show signature verification code
   - Explain the security properties

4. **Security Analysis**:
   - Why ECDH alone is insufficient
   - Why signatures are necessary
   - Security properties provided

## 🔍 Using with Wireshark/BurpSuite

### Wireshark:
1. Start Wireshark capture on localhost
2. Run the attack scripts
3. Filter for HTTP traffic to `localhost:5000`
4. Show intercepted key exchange messages
5. Highlight where attacker would modify data

### BurpSuite:
1. Configure BurpSuite as proxy
2. Intercept key exchange requests
3. Modify ephemeral keys in requests
4. Show how signatures prevent modified requests

## ⚠️ Important Notes

- These scripts are for **educational purposes only**
- Do not use for malicious purposes
- The scripts demonstrate concepts, not actual network attacks
- For real testing, use controlled lab environment
- Always get permission before testing on any system

## 📚 References

- RFC 8446 (TLS 1.3) - Key Exchange with Signatures
- ECDH Key Exchange Protocol
- ECDSA Digital Signatures
- MITM Attack Vectors

## 🎓 Learning Objectives

After running these scripts, you should understand:
- ✅ How MITM attacks work on key exchange
- ✅ Why authentication is critical
- ✅ How digital signatures provide authentication
- ✅ Security properties of signed key exchange
- ✅ Code-level implementation of defenses

---

**For questions or issues, refer to your project documentation or consult with your instructor.**


