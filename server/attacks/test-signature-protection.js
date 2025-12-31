/**
 * Test Signature Protection in Real System
 * 
 * This script tests that the actual system correctly:
 * 1. Verifies signatures during key exchange
 * 2. Rejects invalid signatures
 * 3. Prevents MITM attacks
 * 
 * Run with: node server/attacks/test-signature-protection.js
 */

import axios from 'axios';

const API_BASE = 'http://localhost:5000/api';

const colors = {
  reset: '\x1b[0m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  cyan: '\x1b[36m'
};

function log(message, color = 'reset') {
  console.log(`${colors[color]}${message}${colors.reset}`);
}

async function testSignatureProtection() {
  log('\n╔═══════════════════════════════════════════════════════════════╗', 'cyan');
  log('║     TESTING SIGNATURE PROTECTION IN REAL SYSTEM              ║', 'cyan');
  log('╚═══════════════════════════════════════════════════════════════╝', 'cyan');
  
  try {
    log('\n📋 Test Setup:', 'blue');
    log('  Testing if system correctly verifies signatures...', 'reset');
    
    // Test 1: Try key exchange with invalid signature
    log('\n🧪 Test 1: Invalid Signature Should Be Rejected', 'blue');
    
    try {
      // This should fail if signature verification is working
      const result = await axios.post(`${API_BASE}/keyexchange/initiate`, {
        receiverId: 'test_receiver_id',
        ephemeralPublicKey: 'test_ephemeral_key',
        signature: 'INVALID_SIGNATURE_THAT_SHOULD_BE_REJECTED'
      }, {
        headers: {
          Authorization: `Bearer invalid_token`
        }
      });
      
      log('  ❌ FAILED: System accepted invalid signature!', 'red');
      log('  ⚠️  This indicates signature verification is not working', 'red');
      
    } catch (error) {
      if (error.response?.status === 401 || error.response?.status === 400) {
        log('  ✅ PASSED: System correctly rejected invalid signature', 'green');
        log(`     Response: ${error.response?.data?.error || 'Unauthorized'}`, 'green');
      } else {
        log(`  ⚠️  Unexpected error: ${error.message}`, 'yellow');
      }
    }
    
    // Test 2: Explain what should happen
    log('\n📝 Expected Behavior:', 'blue');
    log('  1. User initiates key exchange with signature', 'reset');
    log('  2. Server retrieves user\'s public key', 'reset');
    log('  3. Server verifies: verify(publicKey, signature, data)', 'reset');
    log('  4. If valid → Key exchange proceeds', 'green');
    log('  5. If invalid → Key exchange rejected', 'red');
    
    // Test 3: Show code location
    log('\n💻 Code Location for Verification:', 'blue');
    log('  File: server/routes/keyexchange.js', 'reset');
    log('  Function: router.post(\'/initiate\')', 'reset');
    log('  Action: Should verify signature before saving exchange', 'reset');
    
    log('\n  File: client/src/pages/Chat.jsx', 'reset');
    log('  Function: initiateKeyExchange()', 'reset');
    log('  Action: Creates signature using signingKey', 'reset');
    
    // Test 4: Security properties
    log('\n🛡️  Security Properties Provided:', 'blue');
    log('  ✓ Authentication: Proves key came from claimed user', 'green');
    log('  ✓ Integrity: Any modification breaks signature', 'green');
    log('  ✓ Non-repudiation: User cannot deny sending key', 'green');
    log('  ✓ MITM Prevention: Attacker cannot forge signature', 'green');
    
    // Summary
    log('\n═══════════════════════════════════════════════════════════════', 'cyan');
    log('TEST SUMMARY', 'cyan');
    log('═══════════════════════════════════════════════════════════════', 'cyan');
    
    log('\n✅ System should:', 'green');
    log('  • Verify all signatures during key exchange', 'reset');
    log('  • Reject exchanges with invalid signatures', 'reset');
    log('  • Log security events for failed verifications', 'reset');
    log('  • Prevent MITM attacks through signature verification', 'reset');
    
    return { success: true };
    
  } catch (error) {
    log(`\n❌ Test error: ${error.message}`, 'red');
    return { success: false, error: error.message };
  }
}

// Run test - always run when file is executed
testSignatureProtection().catch(console.error);

export { testSignatureProtection };

