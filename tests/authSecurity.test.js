const {
  validatePassword,
  validateSessionSecret,
  validateProductionSecrets,
  sessionCookieOptions,
  establishAuthenticatedSession
} = require('../utils/authSecurity');
const { csrfProtection } = require('../middleware/security');
const { adminAuth, resellerAuth, requireRole } = require('../middleware/authMiddleware');

describe('authentication hardening helpers', () => {
  test('accepts passwords within 12 characters and bcrypt 72-byte limits', () => {
    expect(validatePassword('twelveChars!')).toBe(true);
    expect(validatePassword('short!')).toBe(false);
    expect(validatePassword('é'.repeat(37))).toBe(false);
    expect(validatePassword(`a${'b'.repeat(71)}`)).toBe(true);
  });

  test('requires a stable production session secret and permits development defaults', () => {
    expect(() => validateSessionSecret({ NODE_ENV: 'production' })).toThrow(/SESSION_SECRET/);
    expect(() => validateSessionSecret({ NODE_ENV: 'production', SESSION_SECRET: 'x'.repeat(32) })).not.toThrow();
    expect(() => validateSessionSecret({ NODE_ENV: 'development' })).not.toThrow();
  });

  test('fails production startup when encryption or network authentication secrets are missing', () => {
    expect(() => validateProductionSecrets({ NODE_ENV: 'production', SESSION_SECRET: 's'.repeat(32) })).toThrow(/ENCRYPTION_KEY/);
    expect(() => validateProductionSecrets({
      NODE_ENV: 'production', SESSION_SECRET: 's'.repeat(32), ENCRYPTION_KEY: 'a'.repeat(64),
      RADIUS_SECRET: 'r'.repeat(32), ROUTER_REGISTRATION_SECRET: 't'.repeat(32)
    })).not.toThrow();
  });

  test('sets secure, HTTP-only, same-site cookies in production', () => {
    expect(sessionCookieOptions({ NODE_ENV: 'production' })).toMatchObject({
      secure: true, httpOnly: true, sameSite: 'lax', path: '/'
    });
    expect(sessionCookieOptions({ NODE_ENV: 'development' }).secure).toBe('auto');
  });

  test('regenerates and saves one clean role session on authentication', async () => {
    const req = { session: {
      admin_user: { id: 1 }, hotbando_user: { id: 2 }, csrfToken: 'old-token',
      regenerate: (cb) => { req.session = { save: (done) => done() }; cb(); }
    } };
    await establishAuthenticatedSession(req, 'reseller_user', { id: 3, role: 'reseller' });
    expect(req.session.reseller_user).toEqual({ id: 3, role: 'reseller' });
    expect(req.session.admin_user).toBeUndefined();
    expect(req.session.hotbando_user).toBeUndefined();
  });
});

describe('CSRF and role enforcement', () => {
  test('rejects state changes without the session CSRF token', () => {
    const req = { method: 'POST', path: '/api/logout', body: {}, headers: {}, session: { csrfToken: 'expected' } };
    const res = { status: jest.fn().mockReturnThis(), json: jest.fn() };
    const next = jest.fn();
    csrfProtection.validate(req, res, next);
    expect(res.status).toHaveBeenCalledWith(403);
    expect(next).not.toHaveBeenCalled();
  });

  test('accepts matching CSRF tokens and enforces per-role authorization', () => {
    const req = { method: 'POST', path: '/api/action', body: {}, headers: { 'x-csrf-token': 'expected' }, session: { csrfToken: 'expected' } };
    const res = { status: jest.fn().mockReturnThis(), json: jest.fn() };
    const next = jest.fn();
    csrfProtection.validate(req, res, next);
    expect(next).toHaveBeenCalledTimes(1);

    const apiReq = { session: { reseller_user: { role: 'reseller', id: 8 } }, originalUrl: '/api/admin/action' };
    const apiRes = { status: jest.fn().mockReturnThis(), json: jest.fn() };
    adminAuth(apiReq, apiRes, jest.fn());
    expect(apiRes.status).toHaveBeenCalledWith(401);

    apiReq.user = { role: 'reseller' };
    const roleRes = { status: jest.fn().mockReturnThis(), json: jest.fn() };
    requireRole('admin')(apiReq, roleRes, jest.fn());
    expect(roleRes.status).toHaveBeenCalledWith(403);
  });

  test('refuses invalid reseller sessions', () => {
    const req = { session: { sponsor_user: { role: 'sponsor' } }, originalUrl: '/api/reseller/dashboard' };
    const res = { status: jest.fn().mockReturnThis(), json: jest.fn() };
    resellerAuth(req, res, jest.fn());
    expect(res.status).toHaveBeenCalledWith(401);
  });
});
