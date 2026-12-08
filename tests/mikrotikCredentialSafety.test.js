const mockConnect = jest.fn();
const mockRouterOS = jest.fn();

jest.mock('node-routeros', () => ({
  RouterOSAPI: function RouterOSAPI(options) {
    mockRouterOS(options);
    this.connect = mockConnect;
    this.write = jest.fn(async () => [{ name: 'Site' }]);
    this.close = jest.fn();
  }
}));
jest.mock('../config/database', () => ({ execute: jest.fn() }));
jest.mock('../utils/encryption', () => ({
  isEncrypted: value => typeof value === 'string' && value.startsWith('enc:'),
  decrypt: value => value.slice(4),
  encrypt: value => `enc:${value}`
}));

const db = require('../config/database');
const service = require('../utils/mikrotik');

describe('RouterOS management credentials', () => {
  const previousApiPassword = process.env.MIKROTIK_API_PASSWORD;

  beforeEach(() => {
    jest.clearAllMocks();
    service.connections.clear();
    process.env.MIKROTIK_API_PASSWORD = 'configured-env-password';
  });

  afterAll(() => {
    if (previousApiPassword === undefined) delete process.env.MIKROTIK_API_PASSWORD;
    else process.env.MIKROTIK_API_PASSWORD = previousApiPassword;
  });

  test('offline database status does not prevent a live API probe and a successful probe does not fake heartbeat', async () => {
    db.execute.mockResolvedValueOnce([[{
      id: 1, router_id: 'RT-1', router_name: 'Site', host: '10.77.0.2', port: 8728,
      user: 'hotbando-api', password: 'enc:stored-router-password', status: 'offline'
    }]]);
    mockConnect.mockResolvedValueOnce();

    await service.getRouterConnection('RT-1');

    expect(mockRouterOS).toHaveBeenCalledTimes(1);
    expect(mockRouterOS.mock.calls[0][0]).toMatchObject({
      host: '10.77.0.2', user: 'hotbando-api', password: 'stored-router-password'
    });
    expect(db.execute).toHaveBeenCalledTimes(1);
    expect(db.execute.mock.calls[0][0]).toMatch(/^SELECT \* FROM mikrotiks/);
  });

  test('does not guess admin, empty, or environment passwords after stored credential failure', async () => {
    db.execute.mockResolvedValueOnce([[{
      id: 2, router_id: 'RT-2', router_name: 'Site 2', host: '10.77.0.3', port: 8728,
      user: 'hotbando-api', password: 'enc:stored-router-password', status: 'offline'
    }]]);
    mockConnect.mockRejectedValueOnce(new Error('authentication failed'));

    await expect(service.getRouterConnection('RT-2')).rejects.toMatchObject({
      code: 'HB-MIKROTIK-CONNECTION-FAILED'
    });
    expect(mockRouterOS).toHaveBeenCalledTimes(1);
    expect(mockRouterOS.mock.calls[0][0].password).toBe('stored-router-password');
    expect(db.execute).toHaveBeenCalledTimes(1);
  });

  test('empty stored credential fails with an actionable message without attempting default login', async () => {
    db.execute.mockResolvedValueOnce([[{
      id: 3, router_id: 'RT-3', router_name: 'Site 3', host: '10.77.0.4', port: 8728,
      user: 'admin', password: '', status: 'offline'
    }]]);

    await expect(service.getRouterConnection('RT-3')).rejects.toThrow(/Router API password is not configured/);
    expect(mockRouterOS).not.toHaveBeenCalled();
  });
});
