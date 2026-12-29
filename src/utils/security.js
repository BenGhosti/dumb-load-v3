/**
 * Core security utilities for authentication and protection.
 * Implements rate limiting, PIN validation, and secure string comparison.
 * Manages login attempts and security-related cleanup tasks.
 */

const crypto = require('crypto');
const logger = require('./logger');

/**
 * Store for login attempts with progressive lockout state.
 * @type {Map<string, {count: number, lastAttempt: number, lockoutUntil: number, lockoutLevel: number}>}
 */
const loginAttempts = new Map();

// Constants
const MAX_ATTEMPTS = 5;
const LOCKOUT_DURATION = 15 * 60 * 1000; // initial lockout: 15 minutes
const LOCKOUT_BACKOFF_FACTOR = 2;
const MAX_LOCKOUT_DURATION = 24 * 60 * 60 * 1000; // cap at 24 hours
const PENALTY_RESET_AFTER = 24 * 60 * 60 * 1000; // decay escalation after 24h of inactivity

let cleanupInterval;

/**
 * Calculate the lockout duration for an escalation level.
 * Level 0 = 15m, 1 = 30m, 2 = 1h, ... capped at 24h.
 * @param {number} level - Zero-based lockout level
 * @returns {number} Lockout duration in milliseconds
 */
function getLockoutDurationMs(level) {
  const safeLevel = Number.isInteger(level) && level > 0 ? level : 0;
  return Math.min(
    LOCKOUT_DURATION * Math.pow(LOCKOUT_BACKOFF_FACTOR, safeLevel),
    MAX_LOCKOUT_DURATION
  );
}

/**
 * Check whether an attempt entry is stale and can be removed.
 * @param {{lastAttempt: number, lockoutUntil: number}} attempts
 * @param {number} now
 * @returns {boolean}
 */
function isStaleEntry(attempts, now) {
  if (attempts.lockoutUntil > now) return false;
  const reference = attempts.lockoutUntil || attempts.lastAttempt || 0;
  return now - reference >= PENALTY_RESET_AFTER;
}

/**
 * Start the cleanup interval for old lockouts
 * @returns {NodeJS.Timeout} The interval handle
 */
function startCleanupInterval() {
  if (cleanupInterval) {
    clearInterval(cleanupInterval);
  }
  
  cleanupInterval = setInterval(() => {
    const now = Date.now();
    let cleaned = 0;
    for (const [ip, attempts] of loginAttempts.entries()) {
      if (isStaleEntry(attempts, now)) {
        loginAttempts.delete(ip);
        cleaned++;
      }
    }
    if (cleaned > 0) {
      logger.info(`Cleaned up ${cleaned} expired lockouts`);
    }
  }, 60000); // Check every minute
  
  return cleanupInterval;
}

/**
 * Stop the cleanup interval
 */
function stopCleanupInterval() {
  if (cleanupInterval) {
    clearInterval(cleanupInterval);
    cleanupInterval = null;
  }
}

// Start cleanup interval unless disabled
if (!process.env.DISABLE_BATCH_CLEANUP && !process.env.DISABLE_SECURITY_CLEANUP) {
  startCleanupInterval();
}

/**
 * Reset login attempts and lockout escalation for an IP
 * @param {string} ip - IP address
 */
function resetAttempts(ip) {
  loginAttempts.delete(ip);
  logger.info(`Reset login attempts for IP: ${ip}`);
}

/**
 * Get current lockout information for an IP
 * @param {string} ip - IP address
 * @returns {{locked: boolean, remainingMs: number, lockoutLevel: number}}
 */
function getLockoutState(ip) {
  const attempts = loginAttempts.get(ip);
  if (!attempts) {
    return { locked: false, remainingMs: 0, lockoutLevel: 0 };
  }

  const now = Date.now();
  if (attempts.lockoutUntil > now) {
    return {
      locked: true,
      remainingMs: attempts.lockoutUntil - now,
      lockoutLevel: attempts.lockoutLevel || 0,
    };
  }

  return { locked: false, remainingMs: 0, lockoutLevel: attempts.lockoutLevel || 0 };
}

/**
 * Check if an IP is locked out
 * @param {string} ip - IP address
 * @returns {boolean} True if IP is locked out
 */
function isLockedOut(ip) {
  return getLockoutState(ip).locked;
}

/**
 * Record a failed login attempt for an IP.
 * After MAX_ATTEMPTS failures the IP is locked out; repeated lockouts
 * escalate exponentially up to MAX_LOCKOUT_DURATION.
 * Requests while already locked do not extend or escalate the lockout.
 * @param {string} ip - IP address
 * @returns {{count: number, lastAttempt: number, lockoutUntil: number, lockoutLevel: number, lockoutDurationMs: number}} Attempt details
 */
function recordAttempt(ip) {
  const now = Date.now();
  let attempts = loginAttempts.get(ip);
  if (!attempts) {
    attempts = { count: 0, lastAttempt: 0, lockoutUntil: 0, lockoutLevel: 0 };
  }

  // Already locked: return current state without extending or escalating.
  if (attempts.lockoutUntil > now) {
    logger.warn(`Attempt from locked out IP: ${ip}`);
    return { ...attempts, lockoutDurationMs: attempts.lockoutUntil - now };
  }

  // Reset stale penalty state after a long period without failures.
  if (attempts.lastAttempt && now - attempts.lastAttempt >= PENALTY_RESET_AFTER) {
    attempts.count = 0;
    attempts.lockoutLevel = 0;
    attempts.lockoutUntil = 0;
  }

  // Previous lockout expired: start a new failure cycle, keep escalation level.
  if (attempts.lockoutUntil && attempts.lockoutUntil <= now && attempts.count >= MAX_ATTEMPTS) {
    attempts.count = 0;
    attempts.lockoutUntil = 0;
  }

  attempts.count += 1;
  attempts.lastAttempt = now;
  let lockoutDurationMs = 0;

  if (attempts.count >= MAX_ATTEMPTS) {
    lockoutDurationMs = getLockoutDurationMs(attempts.lockoutLevel);
    attempts.lockoutUntil = now + lockoutDurationMs;
    attempts.lockoutLevel += 1;
    logger.warn(
      `IP ${ip} locked out for ${Math.ceil(lockoutDurationMs / 60000)} minutes ` +
      `(lockout level ${attempts.lockoutLevel})`
    );
  }

  loginAttempts.set(ip, attempts);
  logger.warn(`Recorded failed login attempt for IP: ${ip} (attempt ${attempts.count})`);
  return { ...attempts, lockoutDurationMs };
}

/**
 * Validate and clean PIN
 * @param {string} pin - PIN to validate
 * @returns {string|null} Cleaned PIN or null if invalid
 */
function validatePin(pin) {
  if (!pin || typeof pin !== 'string') return null;
  const cleanPin = pin.replace(/\D/g, '');
  return cleanPin.length >= 4 && cleanPin.length <= 10 ? cleanPin : null;
}

/**
 * Compare two strings in constant time
 * @param {string} a - First string
 * @param {string} b - Second string
 * @returns {boolean} True if strings match
 */
function safeCompare(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }
  
  try {
    return crypto.timingSafeEqual(
      Buffer.from(a.padEnd(32)),
      Buffer.from(b.padEnd(32))
    );
  } catch (err) {
    logger.error(`Safe compare error: ${err.message}`);
    return false;
  }
}

module.exports = {
  MAX_ATTEMPTS,
  LOCKOUT_DURATION,
  LOCKOUT_BACKOFF_FACTOR,
  MAX_LOCKOUT_DURATION,
  PENALTY_RESET_AFTER,
  getLockoutDurationMs,
  getLockoutState,
  resetAttempts,
  isLockedOut,
  recordAttempt,
  validatePin,
  safeCompare,
  startCleanupInterval,
  stopCleanupInterval
};
