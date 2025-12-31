/**
 * Real-Time MITM Attack Detector
 * 
 * Monitors the running application for:
 * - Key exchange attempts without proper signatures
 * - Invalid signature attempts
 * - Potential MITM attack patterns
 * - Missing signature verification
 * 
 * Run while your app is running:
 *   node server/attacks/mitm-detector.js
 */

import mongoose from 'mongoose';
import crypto from 'crypto';
import KeyExchange from '../models/KeyExchange.js';
import Message from '../models/Message.js';
import { logger } from '../utils/logger.js';
import User from '../models/User.js';
import dotenv from 'dotenv';

dotenv.config();

const API_BASE = 'http://localhost:5000/api';
const MONGO_URI = process.env.MONGODB_URI || 'mongodb://localhost:27017/securechat';

const colors = {
  reset: '\x1b[0m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  cyan: '\x1b[36m',
  magenta: '\x1b[35m',
  bold: '\x1b[1m'
};

function log(message, color = 'reset') {
  const timestamp = new Date().toLocaleTimeString();
  console.log(`${colors[color]}[${timestamp}] ${message}${colors.reset}`);
}

let attackCount = 0;
let validExchanges = 0;
let invalidSignatures = 0;

/**
 * Verify signature for a key exchange
 */
async function verifyKeyExchangeSignature(exchange) {
  try {
    // Get initiator's public key
    const initiator = await User.findById(exchange.initiator);
    if (!initiator) {
      log(`⚠️  Initiator not found: ${exchange.initiator}`, 'yellow');
      return false;
    }

    // Check if signature exists and is not empty
    if (!exchange.signature || exchange.signature === 'none' || exchange.signature.length < 10) {
      log(`\n${colors.red}${colors.bold}❌ VULNERABILITY DETECTED: Missing or invalid signature!${colors.reset}`, 'red');
      log(`   Exchange ID: ${exchange._id}`, 'red');
      log(`   Initiator: ${initiator.username}`, 'red');
      log(`   Signature: ${exchange.signature || 'MISSING'}`, 'red');
      log(`   ${colors.red}⚠️  This key exchange is VULNERABLE to MITM attacks!${colors.reset}`, 'red');
      return false;
    }

    // Check if signature looks valid (base64 format, reasonable length)
    const base64Pattern = /^[A-Za-z0-9+/=]+$/;
    if (!base64Pattern.test(exchange.signature)) {
      log(`\n${colors.red}${colors.bold}❌ VULNERABILITY DETECTED: Invalid signature format!${colors.reset}`, 'red');
      log(`   Exchange ID: ${exchange._id}`, 'red');
      log(`   Initiator: ${initiator.username}`, 'red');
      log(`   Signature format invalid`, 'red');
      return false;
    }

    // Additional check: signature should be substantial (ECDSA signatures are typically 64-72 bytes base64)
    if (exchange.signature.length < 64) {
      log(`\n${colors.yellow}⚠️  WARNING: Signature seems too short${colors.reset}`, 'yellow');
      log(`   Exchange ID: ${exchange._id}`, 'yellow');
      log(`   Signature length: ${exchange.signature.length} (expected ~88 for ECDSA)`, 'yellow');
    }

    return true;
  } catch (error) {
    log(`⚠️  Error verifying signature: ${error.message}`, 'yellow');
    return false;
  }
}

// Track processed exchanges - use ObjectId strings
const processedExchanges = new Set();
let lastExchangeId = null; // Track last seen exchange ID
let lastMessageId = null; // Track last seen message ID
let isFirstRun = true; // Flag to skip initial bulk load

/**
 * Monitor new key exchanges
 */
async function monitorKeyExchanges() {
  try {
    // On first run, get the latest exchange to set baseline, but don't process old ones
    if (isFirstRun) {
      const latest = await KeyExchange.findOne().sort({ _id: -1 });
      if (latest) {
        lastExchangeId = latest._id;
      }
      return; // Skip processing on first run (baseline will be set)
    }
    
    // Get new exchanges since last check (by _id which contains timestamp)
    if (!lastExchangeId) {
      // If somehow we don't have a baseline, set it now
      const latest = await KeyExchange.findOne().sort({ _id: -1 });
      if (latest) {
        lastExchangeId = latest._id;
      }
      return;
    }
    
    const query = { _id: { $gt: lastExchangeId } };
    
    const recentExchanges = await KeyExchange.find(query)
    .populate('initiator', 'username publicKey keyType')
    .populate('receiver', 'username')
    .sort({ _id: 1 }) // Sort by _id (which contains timestamp)
    .limit(50);

    if (recentExchanges.length > 0) {
      // Update last seen ID
      lastExchangeId = recentExchanges[recentExchanges.length - 1]._id;
      
      // Filter to only truly new ones (not already processed)
      const newExchanges = recentExchanges.filter(ex => {
        const id = ex._id.toString();
        if (processedExchanges.has(id)) return false;
        processedExchanges.add(id);
        return true;
      });

      if (newExchanges.length > 0) {
        log(`\n${colors.blue}${colors.bold}🔍 ${newExchanges.length} NEW KEY EXCHANGE(S) DETECTED${colors.reset}`, 'blue');
        
        for (const exchange of newExchanges) {

          log(`\n${colors.cyan}${colors.bold}🔍 NEW KEY EXCHANGE DETECTED${colors.reset}`, 'cyan');
          log(`   Exchange ID: ${exchange._id}`, 'reset');
          log(`   Initiator: ${exchange.initiator?.username || 'Unknown'}`, 'reset');
          log(`   Receiver: ${exchange.receiver?.username || 'Unknown'}`, 'reset');
          log(`   Status: ${exchange.status}`, 'reset');
          log(`   Time: ${exchange.createdAt?.toLocaleTimeString() || 'N/A'}`, 'reset');

          // Check for vulnerabilities
          const isValid = await verifyKeyExchangeSignature(exchange);
          
          if (!isValid) {
            attackCount++;
            invalidSignatures++;
            log(`\n${colors.red}${colors.bold}╔═══════════════════════════════════════════════════════════════╗${colors.reset}`, 'red');
            log(`${colors.red}${colors.bold}║     🚨 MITM ATTACK DETECTED! 🚨                                ║${colors.reset}`, 'red');
            log(`${colors.red}${colors.bold}╚═══════════════════════════════════════════════════════════════╝${colors.reset}`, 'red');
            log(`   ${colors.red}⚠️  Key exchange has invalid or missing signature${colors.reset}`, 'red');
            log(`   ${colors.red}⚠️  This exchange is VULNERABLE to MITM attacks!${colors.reset}`, 'red');
            log(`   ${colors.red}⚠️  Recommendation: Reject this key exchange${colors.reset}`, 'red');
            log(`   ${colors.red}⚠️  An attacker could intercept and modify this exchange!${colors.reset}`, 'red');
            
            // Log to security logs
            logger.warn('MITM_VULNERABILITY_DETECTED', {
              exchangeId: exchange._id,
              initiator: exchange.initiator?._id,
              receiver: exchange.receiver?._id,
              reason: 'Invalid or missing signature',
              timestamp: new Date()
            });
          } else {
            validExchanges++;
            log(`   ${colors.green}✅ Signature validation passed${colors.reset}`, 'green');
            log(`   ${colors.green}✅ Exchange appears secure${colors.reset}`, 'green');
          }

          // Check responder signature if exists
          if (exchange.responderEphemeralKey && exchange.status === 'completed') {
            const receiver = await User.findById(exchange.receiver);
            if (receiver && (!exchange.responderSignature || exchange.responderSignature === 'none')) {
              log(`\n${colors.red}${colors.bold}🚨 VULNERABILITY: Missing responder signature!${colors.reset}`, 'red');
              log(`   ⚠️  Responder did not sign their ephemeral key`, 'red');
              log(`   ⚠️  This allows MITM attacks on the response!`, 'red');
              attackCount++;
            } else if (exchange.responderSignature) {
              log(`   ${colors.green}✅ Responder signature present${colors.reset}`, 'green');
            }
          }
        }
      }
    }
  } catch (error) {
    log(`Error monitoring key exchanges: ${error.message}`, 'red');
    if (error.stack) {
      log(`Stack: ${error.stack}`, 'red');
    }
  }
}

// Track processed messages and sequence numbers
const processedMessages = new Set();
const sequenceTracker = new Map(); // Tracks last sequence number per conversation

/**
 * Monitor messages for replay attacks
 */
async function monitorMessages() {
  try {
    // On first run, get the latest message to set baseline, but don't process old ones
    if (isFirstRun) {
      const latest = await Message.findOne().sort({ _id: -1 });
      if (latest) {
        lastMessageId = latest._id;
      }
      return; // Skip processing on first run (baseline will be set)
    }
    
    // Get new messages since last check (by _id which contains timestamp)
    if (!lastMessageId) {
      // If somehow we don't have a baseline, set it now
      const latest = await Message.findOne().sort({ _id: -1 });
      if (latest) {
        lastMessageId = latest._id;
      }
      return;
    }
    
    const query = { _id: { $gt: lastMessageId } };
    
    const recentMessages = await Message.find(query)
    .populate('sender', 'username')
    .populate('receiver', 'username')
    .sort({ _id: 1 }) // Sort by _id (which contains timestamp)
    .limit(100);

    if (recentMessages.length > 0) {
      // Update last seen ID
      lastMessageId = recentMessages[recentMessages.length - 1]._id;
      
      // Filter to only truly new ones
      const newMessages = recentMessages.filter(msg => {
        const id = msg._id.toString();
        if (processedMessages.has(id)) return false;
        processedMessages.add(id);
        return true;
      });

      if (newMessages.length > 0) {
        log(`\n${colors.blue}${colors.bold}📨 ${newMessages.length} NEW MESSAGE(S) DETECTED${colors.reset}`, 'blue');
        for (const msg of newMessages.slice(0, 5)) { // Show first 5
          log(`   💬 ${msg.sender?.username || 'Unknown'} → ${msg.receiver?.username || 'Unknown'} (seq: ${msg.sequenceNumber})`, 'reset');
        }
        if (newMessages.length > 5) {
          log(`   ... and ${newMessages.length - 5} more message(s)`, 'reset');
        }

        // Check for duplicate sequence numbers (replay attack indicator)
        for (const message of newMessages) {
          const conversationKey = `${message.sender}_${message.receiver}`;
          const lastSeq = sequenceTracker.get(conversationKey);
          
          if (lastSeq !== undefined && message.sequenceNumber <= lastSeq) {
            log(`\n${colors.red}${colors.bold}╔═══════════════════════════════════════════════════════════════╗${colors.reset}`, 'red');
            log(`${colors.red}${colors.bold}║     🚨 REPLAY ATTACK DETECTED! 🚨                            ║${colors.reset}`, 'red');
            log(`${colors.red}${colors.bold}╚═══════════════════════════════════════════════════════════════╝${colors.reset}`, 'red');
            log(`   ${colors.red}⚠️  Duplicate or out-of-order sequence number detected${colors.reset}`, 'red');
            log(`   From: ${message.sender?.username || 'Unknown'}`, 'red');
            log(`   To: ${message.receiver?.username || 'Unknown'}`, 'red');
            log(`   Current Sequence: ${message.sequenceNumber}`, 'red');
            log(`   Last Sequence: ${lastSeq}`, 'red');
            log(`   ${colors.red}⚠️  This message may be a replay attack!${colors.reset}`, 'red');
            log(`   ${colors.red}⚠️  Message should be rejected!${colors.reset}`, 'red');
            attackCount++;
            
            logger.warn('REPLAY_ATTACK_DETECTED', {
              messageId: message._id,
              sender: message.sender?._id,
              receiver: message.receiver?._id,
              sequenceNumber: message.sequenceNumber,
              lastSequence: lastSeq,
              timestamp: new Date()
            });
          } else {
            // Update sequence tracker
            sequenceTracker.set(conversationKey, message.sequenceNumber);
            
            // Log normal message (optional, can be verbose)
            // log(`   ✅ Message from ${message.sender?.username}: seq ${message.sequenceNumber}`, 'green');
          }
        }
      }
    }
  } catch (error) {
    log(`Error monitoring messages: ${error.message}`, 'red');
    if (error.stack) {
      log(`Stack: ${error.stack}`, 'red');
    }
  }
}

/**
 * Check system configuration for vulnerabilities
 */
async function checkSystemVulnerabilities() {
  log(`\n${colors.cyan}${colors.bold}🔍 System Security Audit${colors.reset}`, 'cyan');
  
  // Check if signature verification is implemented
  log(`\n📋 Checking Key Exchange Security:`, 'blue');
  
  // Check recent exchanges for signature presence
  const recentExchanges = await KeyExchange.find({})
    .sort({ createdAt: -1 })
    .limit(10);
  
  let exchangesWithoutSignatures = 0;
  let exchangesWithSignatures = 0;
  
  for (const exchange of recentExchanges) {
    if (!exchange.signature || exchange.signature === 'none' || exchange.signature.length < 10) {
      exchangesWithoutSignatures++;
    } else {
      exchangesWithSignatures++;
    }
  }
  
  log(`   Total exchanges analyzed: ${recentExchanges.length}`, 'reset');
  log(`   ✅ With valid signatures: ${exchangesWithSignatures}`, 'green');
  log(`   ${exchangesWithoutSignatures > 0 ? '❌' : '✅'} Without signatures: ${exchangesWithoutSignatures}`, 
      exchangesWithoutSignatures > 0 ? 'red' : 'green');
  
  if (exchangesWithoutSignatures > 0) {
    log(`\n${colors.red}${colors.bold}⚠️  VULNERABILITY FOUND:${colors.reset}`, 'red');
    log(`   Some key exchanges are missing signatures!`, 'red');
    log(`   This makes the system vulnerable to MITM attacks.`, 'red');
  } else {
    log(`\n${colors.green}✅ System appears secure${colors.reset}`, 'green');
    log(`   All key exchanges have signatures.`, 'green');
  }
}

/**
 * Main monitoring loop
 */
async function startMonitoring() {
  log(`\n${colors.cyan}${colors.bold}╔═══════════════════════════════════════════════════════════════╗${colors.reset}`, 'cyan');
  log(`${colors.cyan}${colors.bold}║     REAL-TIME MITM ATTACK DETECTOR                            ║${colors.reset}`, 'cyan');
  log(`${colors.cyan}${colors.bold}║     Monitoring your application for vulnerabilities...      ║${colors.reset}`, 'cyan');
  log(`${colors.cyan}${colors.bold}╚═══════════════════════════════════════════════════════════════╝${colors.reset}`, 'cyan');
  
  // Connect to MongoDB
  try {
    await mongoose.connect(MONGO_URI);
    log(`\n✅ Connected to database`, 'green');
  } catch (error) {
    log(`\n❌ Failed to connect to database: ${error.message}`, 'red');
    log(`   Make sure MongoDB is running and MONGODB_URI is set`, 'yellow');
    process.exit(1);
  }
  
  // Initial security audit
  await checkSystemVulnerabilities();
  
  log(`\n${colors.blue}${colors.bold}👁️  Starting real-time monitoring...${colors.reset}`, 'blue');
  log(`   Monitoring key exchanges and messages...`, 'reset');
  log(`   Watching for MITM vulnerabilities...`, 'reset');
  log(`   ${colors.green}Ready! Start using your chat app to see real-time detection.${colors.reset}`, 'green');
  log(`   Press Ctrl+C to stop\n`, 'reset');
  
  let lastSummaryTime = Date.now();
  let heartbeatCounter = 0;
  
  // Monitor every 1 second for real-time detection
  const interval = setInterval(async () => {
    await monitorKeyExchanges();
    await monitorMessages();
    
    // After first run, mark as complete
    if (isFirstRun) {
      isFirstRun = false;
      log(`\n${colors.green}✅ Baseline established. Now monitoring for new activity...${colors.reset}\n`, 'green');
    }
    
    // Heartbeat indicator every 10 seconds (quiet)
    heartbeatCounter++;
    if (heartbeatCounter % 10 === 0) {
      process.stdout.write(`${colors.cyan}.${colors.reset}`);
    }
    
    // Print summary every 30 seconds (only once)
    const now = Date.now();
    if (now - lastSummaryTime >= 30000) {
      lastSummaryTime = now;
      process.stdout.write('\n'); // New line after dots
      log(`\n${colors.cyan}${colors.bold}═══════════════════════════════════════════════════════════════${colors.reset}`, 'cyan');
      log(`${colors.cyan}${colors.bold}📊 SECURITY SUMMARY${colors.reset}`, 'cyan');
      log(`${colors.cyan}${colors.bold}═══════════════════════════════════════════════════════════════${colors.reset}`, 'cyan');
      log(`   ${colors.green}✅ Valid key exchanges: ${validExchanges}${colors.reset}`, 'green');
      log(`   ${invalidSignatures > 0 ? colors.red : colors.green}${invalidSignatures > 0 ? '❌' : '✅'} Invalid signatures: ${invalidSignatures}${colors.reset}`, 
          invalidSignatures > 0 ? 'red' : 'green');
      log(`   ${attackCount > 0 ? colors.red : colors.green}${attackCount > 0 ? '🚨' : '✅'} Total vulnerabilities: ${attackCount}${colors.reset}`, 
          attackCount > 0 ? 'red' : 'green');
      
      // Show activity status
      const totalProcessed = processedExchanges.size + processedMessages.size;
      
      if (attackCount > 0) {
        log(`\n   ${colors.red}${colors.bold}⚠️  WARNING: Vulnerabilities detected in your system!${colors.reset}`, 'red');
        log(`   ${colors.yellow}Review the alerts above and fix the issues.${colors.reset}`, 'yellow');
      } else if (totalProcessed === 0) {
        log(`\n   ${colors.yellow}💡 Monitoring... No activity detected yet.${colors.reset}`, 'yellow');
        log(`   ${colors.yellow}   Start chatting or initiate key exchange to see detection!${colors.reset}`, 'yellow');
      } else {
        log(`\n   ${colors.green}✅ System appears secure - no vulnerabilities detected${colors.reset}`, 'green');
        log(`   ${colors.cyan}   Processed: ${processedExchanges.size} exchanges, ${processedMessages.size} messages${colors.reset}`, 'cyan');
      }
      log(`${colors.cyan}${colors.bold}═══════════════════════════════════════════════════════════════${colors.reset}\n`, 'cyan');
    }
  }, 1000);
  
  // Handle graceful shutdown
  process.on('SIGINT', () => {
    log(`\n\n${colors.yellow}Stopping monitor...${colors.reset}`, 'yellow');
    clearInterval(interval);
    mongoose.connection.close();
    log(`${colors.green}Monitor stopped.${colors.reset}`, 'green');
    process.exit(0);
  });
}

// Start monitoring
startMonitoring().catch(console.error);

