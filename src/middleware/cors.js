const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS ?? process.env.ALLOWED_IFRAME_ORIGINS ?? '').trim();
const NODE_ENV = process.env.NODE_ENV || 'production';
let allowedOrigins = [];
let allowAnyOrigin = false;

function setupOrigins(baseUrl) {
    const normalizedBaseUrl = normalizeOrigin(baseUrl);
    allowedOrigins = [ normalizedBaseUrl ];
    allowAnyOrigin = false;

    if (NODE_ENV === 'development' && (ALLOWED_ORIGINS === '' || ALLOWED_ORIGINS === '*')) {
        // Development convenience only: default to wildcard in dev mode
        allowedOrigins = '*';
        allowAnyOrigin = true;
    } else if (ALLOWED_ORIGINS === '*') {
        // Explicit wildcard: CORS is served without credentials (see below)
        allowedOrigins = '*';
        allowAnyOrigin = true;
    } else if (ALLOWED_ORIGINS) {
        try {
          const allowed = ALLOWED_ORIGINS.split(',').map(origin => origin.trim()).filter(Boolean);
          allowed.forEach(origin => {
              const normalizedOrigin = normalizeOrigin(origin);
              if (normalizedOrigin && normalizedOrigin !== normalizedBaseUrl) allowedOrigins.push(normalizedOrigin);
          });
        }
        catch (error) {
            console.error(`Error setting up ALLOWED_ORIGINS: ${ALLOWED_ORIGINS}:`, error);
        }
    }
    console.log("ALLOWED ORIGINS:", allowedOrigins);
    return allowedOrigins;
}

function normalizeOrigin(origin) {
  if (origin) {
      try {
          const normalizedOrigin = new URL(origin).origin;
          return normalizedOrigin;
      } catch (error) {
          console.error("Error parsing referer URL:", error);
          throw new Error("Error parsing referer URL:", error);
      }
  }
}

function validateOrigin(origin) {
  if (allowAnyOrigin) return true;

  try {
      if (!origin) return false;
      origin = normalizeOrigin(origin);

      if (allowedOrigins.includes(origin)) {
        return true;
      }
      console.warn("Blocked request from origin:", origin);
      return false;
  }
  catch (error) {
      console.error(error);
      return false;
  }
}

function originValidationMiddleware(req, res, next) {
  const origin = req.headers.origin || req.headers.referer;

  // Non-browser clients send neither Origin nor Referer. Authentication
  // cookies are SameSite=Strict, so cross-site browser requests cannot carry
  // a session; any browser request that does send Origin/Referer must match
  // the allowlist (never trust a spoofable Host header as fallback).
  if (!origin) {
      return next();
  }
  if (validateOrigin(origin)) {
      return next();
  }
  return res.status(403).json({ error: 'Forbidden' });
}

function getCorsOptions(baseUrl) {
  setupOrigins(baseUrl);
  const wildcard = allowAnyOrigin;
  const corsOptions = {
    origin: wildcard ? '*' : allowedOrigins,
    // Never combine a wildcard origin with Access-Control-Allow-Credentials
    credentials: !wildcard,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Batch-Id'],
  };
  if (wildcard) {
    console.warn('CORS: wildcard origin enabled WITHOUT credentials. Set ALLOWED_ORIGINS to restrict origins.');
  }
  return corsOptions;
}

module.exports = { getCorsOptions, originValidationMiddleware, validateOrigin, allowedOrigins };