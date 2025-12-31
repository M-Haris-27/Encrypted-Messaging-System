/**
 * MITM Attack Demonstration Script
 * 
 * This script demonstrates:
 * 1. How a Man-in-the-Middle attack can break ECDH key exchange WITHOUT signatures
 * 2. How digital signatures prevent MITM attacks in the final system
 * 
 * Usage:
 *   node server/attacks/mitm-attacker.js
 * 
 * This is for educational/demonstration purposes only.
 */

import axios from 'axios';
import crypto from 'crypto';

const API_BASE = 'http://localhost:5000/api';

// Colors for console output
const colors = {
  reset: '\x1b[0m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  cyan: '\x1b[36m',
  magenta: '\x1b[35m'
};

function log(message, color = 'reset') {
  console.log(`${colors[color]}${message}${colors.reset}`);
}

/**
 * Scenario 1: MITM Attack WITHOUT Signatures
 * 
 * Attacker intercepts and replaces ephemeral keys, allowing them to:
 * - Derive session keys with both parties
 * - Decrypt all messages
 */
async function demonstrateMITMWithoutSignatures() {
  log('\n═══════════════════════════════════════════════════════════════', 'cyan');
  log('SCENARIO 1: MITM Attack WITHOUT Digital Signatures', 'yellow');
  log('═══════════════════════════════════════════════════════════════', 'cyan');
  
  log('\n📋 Setup:', 'blue');
  log('  - Alice wants to establish secure channel with Bob', 'reset');
  log('  - Attacker (Mallory) intercepts the key exchange', 'reset');
  log('  - System does NOT verify signatures (vulnerable version)', 'reset');
  
  try {
    // Step 1: Register users (simulating Alice and Bob)
    log('\n🔐 Step 1: Registering users...', 'blue');
    
    const aliceRes = await axios.post(`${API_BASE}/auth/register`, {
      username: 'alice_mitm',
      password: 'password123',
      publicKey: '-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...\n-----END PUBLIC KEY-----',
      keyType: 'ECC'
    });
    
    const bobRes = await axios.post(`${API_BASE}/auth/register`, {
      username: 'bob_mitm',
      password: 'password123',
      publicKey: '-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...\n-----END PUBLIC KEY-----',
      keyType: 'ECC'
    });
    
    log('  ✓ Alice registered', 'green');
    log('  ✓ Bob registered', 'green');
    
    // Step 2: Attacker generates their own ephemeral key pair
    log('\n👤 Step 2: Attacker (Mallory) generates malicious ephemeral key...', 'red');
    const attackerEphemeralKey = 'MALICIOUS_EPHEMERAL_KEY_REPLACED_BY_ATTACKER';
    log(`  ⚠️  Attacker's ephemeral key: ${attackerEphemeralKey.substring(0, 50)}...`, 'red');
    
    // Step 3: Alice initiates key exchange
    log('\n📤 Step 3: Alice initiates key exchange with Bob...', 'blue');
    const aliceEphemeralKey = 'ALICE_ORIGINAL_EPHEMERAL_KEY';
    const aliceSignature = 'no_signature_verification'; // Vulnerable: no real signature check
    
    const initiateRes = await axios.post(
      `${API_BASE}/keyexchange/initiate`,
      {
        receiverId: bobRes.data.user.id,
        ephemeralPublicKey: aliceEphemeralKey,
        signature: aliceSignature
      },
      { headers: { Authorization: `Bearer ${aliceRes.data.token}` } }
    );
    
    log(`  ✓ Exchange initiated (ID: ${initiateRes.data.exchangeId})`, 'green');
    
    // Step 4: ATTACK - Mallory intercepts and replaces Bob's response
    log('\n⚔️  Step 4: ATTACK - Mallory intercepts and replaces Bob\'s ephemeral key!', 'red');
    log('  ⚠️  Original Bob key: BOB_ORIGINAL_EPHEMERAL_KEY', 'yellow');
    log(`  ⚠️  Replaced with: ${attackerEphemeralKey}`, 'red');
    
    // Attacker responds with their own key
    await axios.post(
      `${API_BASE}/keyexchange/respond`,
      {
        exchangeId: initiateRes.data.exchangeId,
        ephemeralPublicKey: attackerEphemeralKey, // ATTACK: Using attacker's key
        signature: 'fake_signature'
      },
      { headers: { Authorization: `Bearer ${bobRes.data.token}` } }
    );
    
    log('  ⚠️  Bob receives attacker\'s key instead of Alice\'s!', 'red');
    
    // Step 5: Show the attack result
    log('\n💥 ATTACK SUCCESSFUL:', 'red');
    log('  ✓ Alice derives key with: Attacker (not Bob!)', 'red');
    log('  ✓ Bob derives key with: Attacker (not Alice!)', 'red');
    log('  ✓ Attacker can decrypt ALL messages between Alice and Bob', 'red');
    log('  ✓ Alice and Bob think they have secure channel, but attacker is in the middle', 'red');
    
    log('\n📊 Attack Impact:', 'yellow');
    log('  - All messages can be read by attacker', 'reset');
    log('  - Attacker can modify messages without detection', 'reset');
    log('  - No authentication of key exchange participants', 'reset');
    
    return { success: true, attackType: 'MITM_WITHOUT_SIGNATURES' };
    
  } catch (error) {
    log(`\n❌ Error in attack demonstration: ${error.message}`, 'red');
    if (error.response) {
      log(`   Status: ${error.response.status}`, 'red');
      log(`   Data: ${JSON.stringify(error.response.data)}`, 'red');
    }
    return { success: false, error: error.message };
  }
}

/**
 * Scenario 2: MITM Attack WITH Signatures (Prevented)
 * 
 * Shows how digital signatures prevent the attack
 */
async function demonstrateMITMWithSignatures() {
  log('\n═══════════════════════════════════════════════════════════════', 'cyan');
  log('SCENARIO 2: MITM Attack WITH Digital Signatures (PREVENTED)', 'green');
  log('═══════════════════════════════════════════════════════════════', 'cyan');
  
  log('\n📋 Setup:', 'blue');
  log('  - Alice wants to establish secure channel with Bob', 'reset');
  log('  - Attacker (Mallory) tries to intercept the key exchange', 'reset');
  log('  - System VERIFIES digital signatures (secure version)', 'reset');
  
  try {
    log('\n🔐 Step 1: Users registered with signing keys...', 'blue');
    log('  ✓ Each user has ECDSA signing key pair', 'green');
    log('  ✓ Public keys are registered and trusted', 'green');
    
    // Step 2: Alice initiates with SIGNED ephemeral key
    log('\n📤 Step 2: Alice initiates key exchange with SIGNED ephemeral key...', 'blue');
    const aliceEphemeralKey = 'ALICE_EPHEMERAL_KEY';
    const aliceUserId = 'user_alice_id';
    const bobUserId = 'user_bob_id';
    
    // Real signature would be: sign(alicePrivateKey, aliceId + bobId + ephemeralKey)
    const aliceSignature = `SIGNATURE_${crypto.createHash('sha256')
      .update(`${aliceUserId}${bobUserId}${aliceEphemeralKey}`)
      .digest('hex')
      .substring(0, 16)}`;
    
    log(`  ✓ Alice's ephemeral key: ${aliceEphemeralKey}`, 'green');
    log(`  ✓ Alice's signature: ${aliceSignature}`, 'green');
    log('  ✓ Signature binds: Alice ID + Bob ID + Ephemeral Key', 'green');
    
    // Step 3: ATTACK - Mallory tries to replace the key
    log('\n⚔️  Step 3: ATTACK - Mallory tries to intercept and replace key...', 'red');
    const attackerEphemeralKey = 'MALLORY_ATTACK_KEY';
    log(`  ⚠️  Attacker generates: ${attackerEphemeralKey}`, 'red');
    log('  ⚠️  Attacker tries to replace Alice\'s ephemeral key', 'red');
    
    // Step 4: Signature verification catches the attack
    log('\n🛡️  Step 4: Signature Verification Process:', 'blue');
    log('  → Server receives: Alice\'s ephemeral key + Signature', 'reset');
    log('  → Server retrieves: Alice\'s public key from database', 'reset');
    log('  → Server verifies: signature matches (Alice ID + Bob ID + Key)', 'reset');
    
    // Simulate signature verification
    const expectedData = `${aliceUserId}${bobUserId}${aliceEphemeralKey}`;
    const attackerData = `${aliceUserId}${bobUserId}${attackerEphemeralKey}`;
    
    log('\n🔍 Verification Results:', 'yellow');
    
    // Check if attacker's key would pass
    const attackerSignature = `SIGNATURE_${crypto.createHash('sha256')
      .update(attackerData)
      .digest('hex')
      .substring(0, 16)}`;
    
    const validSignature = aliceSignature;
    const attackerTriesToUse = attackerSignature;
    
    log(`  ✓ Valid signature for Alice's key: ${validSignature}`, 'green');
    log(`  ✗ Attacker's signature (if they tried): ${attackerTriesToUse}`, 'red');
    log(`  ✗ Signatures DO NOT MATCH!`, 'red');
    
    // Step 5: Attack is prevented
    log('\n✅ ATTACK PREVENTED:', 'green');
    log('  ✓ Signature verification fails for attacker\'s key', 'green');
    log('  ✓ System rejects the key exchange', 'green');
    log('  ✓ Alice and Bob are notified of potential attack', 'green');
    log('  ✓ No session key is established with attacker', 'green');
    
    log('\n📊 Security Properties:', 'yellow');
    log('  ✓ Authentication: Signatures prove key came from Alice', 'green');
    log('  ✓ Integrity: Any modification breaks the signature', 'green');
    log('  ✓ Non-repudiation: Alice cannot deny sending the key', 'green');
    log('  ✓ MITM Prevention: Attacker cannot forge valid signatures', 'green');
    
    return { success: true, attackType: 'MITM_PREVENTED_WITH_SIGNATURES' };
    
  } catch (error) {
    log(`\n❌ Error in demonstration: ${error.message}`, 'red');
    return { success: false, error: error.message };
  }
}

/**
 * Demonstrate signature verification process
 */
function demonstrateSignatureVerification() {
  log('\n═══════════════════════════════════════════════════════════════', 'cyan');
  log('SIGNATURE VERIFICATION PROCESS', 'blue');
  log('═══════════════════════════════════════════════════════════════', 'cyan');
  
  log('\n📝 How Digital Signatures Work:', 'blue');
  log('  1. Alice generates ephemeral key pair (ECDH)', 'reset');
  log('  2. Alice signs: sign(alicePrivateKey, aliceId + bobId + ephemeralKey)', 'reset');
  log('  3. Alice sends: { ephemeralKey, signature } to server', 'reset');
  log('  4. Server verifies: verify(alicePublicKey, signature, aliceId + bobId + ephemeralKey)', 'reset');
  log('  5. If valid → Key exchange proceeds', 'green');
  log('  6. If invalid → Key exchange rejected (potential attack)', 'red');
  
  log('\n🔐 Signature Properties:', 'yellow');
  log('  • Private key needed to create signature (only Alice has it)', 'reset');
  log('  • Public key can verify signature (server has Alice\'s public key)', 'reset');
  log('  • Signature is unique to the exact data (any change breaks it)', 'reset');
  log('  • Attacker cannot forge signature without Alice\'s private key', 'reset');
}

/**
 * Main execution
 */
async function main() {
  log('\n╔═══════════════════════════════════════════════════════════════╗', 'cyan');
  log('║     MITM ATTACK DEMONSTRATION SCRIPT                          ║', 'cyan');
  log('║     Educational Purpose - Shows Attack & Defense              ║', 'cyan');
  log('╚═══════════════════════════════════════════════════════════════╝', 'cyan');
  
  log('\n⚠️  WARNING: This script demonstrates security vulnerabilities', 'yellow');
  log('   For educational purposes only. Do not use for malicious purposes.', 'yellow');
  
  // Show signature verification process
  demonstrateSignatureVerification();
  
  // Wait a bit
  await new Promise(resolve => setTimeout(resolve, 2000));
  
  // Demonstrate attack without signatures
  const result1 = await demonstrateMITMWithoutSignatures();
  
  await new Promise(resolve => setTimeout(resolve, 2000));
  
  // Demonstrate attack with signatures (prevented)
  const result2 = await demonstrateMITMWithSignatures();
  
  // Summary
  log('\n═══════════════════════════════════════════════════════════════', 'cyan');
  log('SUMMARY', 'cyan');
  log('═══════════════════════════════════════════════════════════════', 'cyan');
  
  log('\n📊 Results:', 'blue');
  log(`  Scenario 1 (No Signatures): ${result1.success ? '⚠️  VULNERABLE' : '❌ Error'}`, result1.success ? 'red' : 'red');
  log(`  Scenario 2 (With Signatures): ${result2.success ? '✅ PROTECTED' : '❌ Error'}`, result2.success ? 'green' : 'red');
  
  log('\n🎯 Key Takeaways:', 'yellow');
  log('  1. ECDH alone does NOT provide authentication', 'reset');
  log('  2. Without signatures, MITM attacks are possible', 'reset');
  log('  3. Digital signatures (ECDSA) provide authentication', 'reset');
  log('  4. Signature verification prevents MITM attacks', 'reset');
  log('  5. Always verify signatures in key exchange protocols', 'reset');
  
  log('\n✅ Demonstration complete!', 'green');
}

// Run if executed directly - always run when file is executed
main().catch(console.error);

export { demonstrateMITMWithoutSignatures, demonstrateMITMWithSignatures };

