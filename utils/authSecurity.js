'use strict';

const MIN_PASSWORD_LENGTH = 12;

function validatePassword(password) {
  return typeof password === 'string' &&
    password.length >= MIN_PASSWORD_LENGTH &&
    Buffer.byteLength(password, 'utf8') <= 72 &&
    !/[\u0000-\u001f\u007f]/.test(password);
}

function validateSessionSecret(env = process.env) {
  if (env.NODE_ENV !== 'production') return;
  const secret = env.SESSION_SECRET;
  if (typeof secret !== 'string' || Buffer.byteLength(secret) < 32) {
    throw new Error('SESSION_SECRET must be set to at least 32 bytes in production');
  }
}

function validateProductionSecrets(env = process.env) {
  validateSessionSecret(env);
  if (env.NODE_ENV !== 'production') return;
  if (!/^[0-9a-f]{64}$/i.test(env.ENCRYPTION_KEY || '')) {
    throw new Error('ENCRYPTION_KEY must be set to 64 hexadecimal characters in production');
  }
  if (Buffer.byteLength(env.RADIUS_SECRET || '') < 32) {
    throw new Error('RADIUS_SECRET must be set to at least 32 bytes in production');
  }
  const registrationSecret = env.ROUTER_REGISTRATION_SECRET || env.RADIUS_SECRET;
  if (Buffer.byteLength(registrationSecret || '') < 32) {
    throw new Error('ROUTER_REGISTRATION_SECRET or a 32-byte RADIUS_SECRET must be set in production');
  }
}

function sessionCookieOptions(env = process.env) {
  return {
    secure: env.NODE_ENV === 'production' || env.COOKIE_SECURE === 'true' ? true : 'auto',
    httpOnly: true,
    sameSite: 'lax',
    path: '/',
    maxAge: Number.parseInt(env.SESSION_MAX_AGE || '', 10) || 24 * 60 * 60 * 1000
  };
}

function regenerateSession(req) {
  return new Promise((resolve, reject) => {
    req.session.regenerate((error) => error ? reject(error) : resolve());
  });
}

function saveSession(req) {
  return new Promise((resolve, reject) => {
    req.session.save((error) => error ? reject(error) : resolve());
  });
}

function destroySession(req) {
  return new Promise((resolve, reject) => {
    if (!req.session) return resolve();
    req.session.destroy((error) => error ? reject(error) : resolve());
  });
}

async function establishAuthenticatedSession(req, roleKey, user) {
  await regenerateSession(req);
  for (const key of ['admin_user', 'sponsor_user', 'bank_user', 'franchise_user', 'reseller_user', 'investor_user', 'hotbando_user']) {
    delete req.session[key];
  }
  req.session[roleKey] = user;
  await saveSession(req);
}

module.exports = { MIN_PASSWORD_LENGTH, validatePassword, validateSessionSecret, validateProductionSecrets, sessionCookieOptions, regenerateSession, saveSession, destroySession, establishAuthenticatedSession };
