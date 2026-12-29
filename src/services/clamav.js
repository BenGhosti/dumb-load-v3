/**
 * ClamAV scan client for clamd (no external dependency).
 * Streams files to clamd using the INSTREAM protocol over TCP.
 * Used for malware scanning of uploads (scope: off/guest/all).
 */

const net = require('net');
const fs = require('fs');
const { config } = require('../config');
const logger = require('../utils/logger');

const CHUNK_SIZE = 64 * 1024;

/**
 * Determine whether a file should be scanned by ClamAV based on scope.
 * @param {boolean} isGuest - Whether the upload comes from a guest session
 * @returns {boolean} True if ClamAV scan applies
 */
function shouldScanClamav(isGuest) {
  if (config.clamavScanEnabled === 'all') return true;
  if (config.clamavScanEnabled === 'guest') return isGuest;
  return false;
}

/**
 * Send a single null-terminated command to clamd and resolve with its reply.
 * All failures (connection errors, timeouts, early close) reject so callers
 * never hang.
 * @param {string} command - Command including trailing NUL (e.g. "zPING\0")
 * @param {Object} [options] - Optional overrides: { host, port, timeoutMs }
 * @returns {Promise<string>} Reply text without the trailing NUL
 */
function sendClamdCommand(command, options = {}) {
  return new Promise((resolve, reject) => {
    const host = options.host || config.clamavHost;
    const port = options.port || config.clamavPort;
    const timeoutMs = options.timeoutMs || config.clamavTimeoutMs;

    const socket = net.createConnection({ host, port });
    let response = '';
    let settled = false;
    let timer = null;

    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      socket.destroy();
      if (err) reject(err);
      else resolve(value);
    };

    timer = setTimeout(() => {
      finish(new Error(`clamd timeout after ${timeoutMs}ms`));
    }, timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();

    socket.on('connect', () => {
      socket.write(command);
    });

    socket.on('data', (data) => {
      response += data.toString('utf8');
      const nulIndex = response.indexOf('\0');
      if (nulIndex !== -1) {
        finish(null, response.slice(0, nulIndex).trim());
      }
    });

    socket.on('error', (err) => {
      finish(err);
    });

    socket.on('close', () => {
      finish(new Error(response ? `incomplete clamd reply: ${response.trim()}` : 'clamd closed connection without reply'));
    });
  });
}

/**
 * Check whether clamd is reachable and responding to PING.
 * @param {Object} [options] - Optional overrides: { host, port, timeoutMs }
 * @returns {Promise<{ok: boolean, error?: string}>}
 */
async function pingClamd(options = {}) {
  const timeoutMs = options.timeoutMs || 5000;
  try {
    const reply = await sendClamdCommand('zPING\0', { timeoutMs, ...options });
    if (/^PONG$/i.test(reply)) return { ok: true };
    return { ok: false, error: `unexpected reply: ${reply || '(empty)'}` };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

/**
 * Probe clamd once at startup and log clear guidance when it is unreachable.
 * Never throws; intended to be called without blocking startup.
 * @returns {Promise<void>}
 */
async function logClamdStartupStatus() {
  if (config.clamavScanEnabled === 'off') return;

  const target = `${config.clamavHost}:${config.clamavPort}`;
  const result = await pingClamd();
  if (result.ok) {
    logger.info(`ClamAV: clamd is reachable at ${target} (scope: ${config.clamavScanEnabled})`);
    return;
  }

  logger.warn(`ClamAV: clamd is NOT reachable at ${target} (${result.error})`);
  const inDocker = fs.existsSync('/.dockerenv');
  if (inDocker && ['127.0.0.1', 'localhost', '::1'].includes(config.clamavHost)) {
    logger.warn(
      'ClamAV: running inside a container but CLAMAV_HOST points to localhost - ' +
      'use the compose service name "clamav" (docker compose sets this automatically).'
    );
  }
  logger.warn(
    `ClamAV: check that the clamav container is running and has finished loading signatures ` +
    `(first start can take a few minutes; see "docker compose logs clamav"). ` +
    `Uploads are ${config.clamavFailOpen ? 'ACCEPTED UNSCANNED (CLAMAV_FAIL_OPEN=true)' : 'REJECTED (fail-closed)'} until clamd is available.`
  );
}

/**
 * Scan a file via clamd INSTREAM protocol.
 * The promise always resolves: connection errors, timeouts, early closes and
 * clamd error replies all resolve with status 'error' instead of hanging.
 * @param {string} filePath - Absolute path of the file to scan
 * @param {Object} [options] - Optional overrides: { host, port, timeoutMs }
 * @returns {Promise<{status: 'ok'|'found'|'error', signature?: string, error?: string}>}
 */
function scanFile(filePath, options = {}) {
  return new Promise((resolve) => {
    const host = options.host || config.clamavHost;
    const port = options.port || config.clamavPort;
    const timeoutMs = options.timeoutMs || config.clamavTimeoutMs;

    const socket = net.createConnection({
      host,
      port,
    });

    let response = '';
    let settled = false;
    let stream = null;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      if (stream) stream.destroy();
      socket.destroy();
      resolve(result);
    };

    socket.setTimeout(timeoutMs);
    socket.on('timeout', () => {
      logger.error(`ClamAV scan timed out after ${timeoutMs}ms (${filePath})`);
      finish({ status: 'error', error: 'clamd timeout' });
    });

    socket.on('error', (err) => {
      logger.error(`ClamAV connection error: ${err.message}`);
      finish({ status: 'error', error: err.message });
    });

    // Always settle if clamd closes the connection without a complete reply
    // (e.g. crash, max connections, or an oversized stream).
    socket.on('close', () => {
      const partial = response.replace(/\0/g, '').trim();
      finish({
        status: 'error',
        error: partial ? `incomplete clamd reply: ${partial}` : 'clamd closed connection without reply',
      });
    });

    socket.on('connect', () => {
      socket.write('zINSTREAM\0');
      stream = fs.createReadStream(filePath, { highWaterMark: CHUNK_SIZE });

      stream.on('data', (chunk) => {
        if (settled) return;
        const len = Buffer.alloc(4);
        len.writeUInt32BE(chunk.length, 0);
        const canContinue = socket.write(len) && socket.write(chunk);
        if (!canContinue) {
          stream.pause();
          socket.once('drain', () => {
            if (!settled && stream) stream.resume();
          });
        }
      });

      stream.on('error', (err) => {
        logger.error(`ClamAV: failed reading file ${filePath}: ${err.message}`);
        finish({ status: 'error', error: err.message });
      });

      stream.on('end', () => {
        if (!settled) {
          socket.write(Buffer.alloc(4, 0)); // zero-length chunk = end of stream
        }
      });
    });

    socket.on('data', (data) => {
      response += data.toString('utf8');
      const nulIndex = response.indexOf('\0');
      if (nulIndex === -1) return;

      const lines = response.slice(0, nulIndex).split('\n').map(l => l.trim()).filter(Boolean);
      const lastLine = lines.length > 0 ? lines[lines.length - 1] : '';

      if (/ FOUND$/.test(lastLine)) {
        const signature = lastLine.replace(/ FOUND$/, '').split(': ').pop().trim();
        logger.warn(`ClamAV: malware detected in ${filePath}: ${signature}`);
        finish({ status: 'found', signature });
      } else if (/^stream: OK$/.test(lastLine)) {
        finish({ status: 'ok' });
      } else {
        const error = lastLine || 'empty clamd reply';
        logger.error(`ClamAV scan error for ${filePath}: ${error}`);
        finish({ status: 'error', error });
      }
    });
  });
}

/**
 * Scan a file and normalize the outcome for upload handling.
 * - clamd down: fail-open (accept + warn) or fail-closed (reject) per config
 * @param {string} filePath - Absolute path
 * @returns {Promise<{ok: boolean, status: string, signature?: string, error?: string}>}
 */
async function runClamavScan(filePath) {
  const result = await scanFile(filePath);
  if (result.status === 'ok') {
    return { ok: true, status: 'clamav-ok' };
  }
  if (result.status === 'found') {
    return { ok: false, status: 'clamav-found', signature: result.signature };
  }
  // error case (unreachable/timeout/read error)
  if (config.clamavFailOpen) {
    logger.warn(`ClamAV scan failed for ${filePath} (${result.error}) - FAIL_OPEN: accepting upload`);
    return { ok: true, status: 'clamav-error', error: result.error };
  }
  logger.warn(`ClamAV scan failed for ${filePath} (${result.error}) - FAIL_CLOSED: rejecting upload`);
  return { ok: false, status: 'clamav-error', error: result.error };
}

module.exports = {
  shouldScanClamav,
  scanFile,
  runClamavScan,
  pingClamd,
  logClamdStartupStatus,
};
