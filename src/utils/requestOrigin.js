/**
 * Derive the public origin of an Express request from its effective protocol
 * (Express respects the configured trust proxy setting) and Host header.
 * Returns null when the Host header is missing or malformed.
 * @param {object} req - Express request object
 * @returns {string|null} Normalized origin (e.g. "https://drop.example:443" -> "https://drop.example") or null
 */
function getRequestOrigin(req) {
  const host = (typeof req?.get === 'function'
    ? req.get('host')
    : req?.headers?.host) || '';
  const trimmedHost = String(host).trim();
  if (!trimmedHost || /[\s/@?#\\]/.test(trimmedHost)) return null;

  const protocol = req?.protocol === 'https' ? 'https' : 'http';
  try {
    return new URL(`${protocol}://${trimmedHost}`).origin;
  } catch {
    return null;
  }
}

module.exports = { getRequestOrigin };
