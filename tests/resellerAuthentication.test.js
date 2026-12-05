jest.mock('../config/database', () => ({ execute: jest.fn() }));

const db = require('../config/database');
const bcrypt = require('bcryptjs');
const controller = require('../controllers/resellerController');

function makeResponse() {
  return {
    statusCode: 200,
    status(code) { this.statusCode = code; return this; },
    json: jest.fn(function (body) { this.body = body; return this; })
  };
}

describe('reseller authentication lifecycle', () => {
  beforeEach(() => jest.clearAllMocks());

  test('successful login replaces the session id, clears stale roles, and saves before response', async () => {
    const hash = bcrypt.hashSync('A-valid-long-password', 4);
    db.execute
      .mockResolvedValueOnce([[{ id: 17, name: 'Reseller', email: 'r@example.test', phone_number: '255700000001', password: hash, location: 'Dar' }]])
      .mockResolvedValueOnce([[{ id: 81 }]]);
    let regenerated = false;
    let saved = false;
    const req = { body: { email: 'r@example.test', password: 'A-valid-long-password' } };
    req.session = {
      admin_user: { id: 1, role: 'super_admin' }, csrfToken: 'old-token',
      regenerate: (callback) => {
        regenerated = true;
        req.session = { save: (saveCallback) => { saved = true; saveCallback(); } };
        callback();
      }
    };
    const res = makeResponse();

    await controller.login(req, res);

    expect(regenerated).toBe(true);
    expect(saved).toBe(true);
    expect(req.session.admin_user).toBeUndefined();
    expect(req.session.csrfToken).toBeUndefined();
    expect(req.session.reseller_user).toMatchObject({ id: 17, role: 'reseller', reseller_id: 81 });
    expect(res.body.success).toBe(true);
  });

  test('registration rejects a short password before any database writes', async () => {
    const res = makeResponse();
    await controller.register({ body: {
      name: 'Test Reseller', email: 'r@example.test', phone: '255700000001', password: 'short'
    }, session: {} }, res);
    expect(res.statusCode).toBe(400);
    expect(db.execute).not.toHaveBeenCalled();
  });
});
