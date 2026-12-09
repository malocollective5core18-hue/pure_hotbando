jest.mock('../config/database', () => ({ execute: jest.fn() }));
jest.mock('../utils/mikrotik', () => ({ getFullRouterStatus: jest.fn(), getFullRouterStatusViaHostAgent: jest.fn(), getRouterHealth: jest.fn() }));
jest.mock('../utils/wireguard', () => ({ getWireGuardPeers: jest.fn() }));

const db = require('../config/database');
const mikrotikService = require('../utils/mikrotik');
const wireguardService = require('../utils/wireguard');
const controller = require('../controllers/adminController');

function response() {
  return {
    statusCode: 200,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; }
  };
}

describe('router status evidence API', () => {
  beforeEach(() => jest.clearAllMocks());

  test('fleet status uses heartbeat_at and a fresh live handshake, never the DB online flag', async () => {
    const now = Date.now();
    db.execute.mockResolvedValueOnce([[
      { router_id: 'RT-1', router_name: 'Site', setup_status: 'configured', status: 'online',
        last_seen: new Date(now).toISOString(), last_heartbeat_at: null, last_poll_at: null,
        setup_completed_at: null, total_users: 0, active_users: 0 }
    ]]);
    wireguardService.getWireGuardPeers.mockResolvedValue({
      success: true, runtimeAvailable: true,
      peers: [{ routerId: 'RT-1', status: 'online', lastHandshakeAt: new Date(now - 20_000).toISOString() }]
    });

    const res = response();
    await controller.getAllRoutersStatus({}, res);
    const router = res.body.routers[0];
    expect(router.operationalState).toBe('degraded');
    expect(router.isOnline).toBe(false);
    expect(router.internetStatus).toBe('unknown');
    expect(router.lastHeartbeatAt).toBeNull();
    expect(router.apiReachable).toBeNull();
    expect(router.cpu).toBeNull();
    expect(router.memory).toBeNull();
    expect(mikrotikService.getFullRouterStatus).not.toHaveBeenCalled();
  });

  test('fleet reports online only with fresh heartbeat and handshake, and leaves API reachability unchecked', async () => {
    const now = Date.now();
    db.execute.mockResolvedValueOnce([[
      { router_id: 'RT-2', router_name: 'Site 2', setup_status: 'configured', status: 'offline',
        last_seen: null, last_heartbeat_at: new Date(now - 30_000).toISOString(),
        last_poll_at: new Date(now - 45_000).toISOString(), setup_completed_at: new Date(now - 60_000).toISOString(),
        total_users: 3, active_users: 1, firmware_version: '7.19', model: 'RB2011UiAS-2HnD', serial_number: 'SN-2' }
    ]]);
    wireguardService.getWireGuardPeers.mockResolvedValue({
      success: true, runtimeAvailable: true,
      peers: [{ routerId: 'RT-2', status: 'online', lastHandshakeAt: new Date(now - 20_000).toISOString() }]
    });

    const res = response();
    await controller.getAllRoutersStatus({}, res);
    const router = res.body.routers[0];
    expect(router.operationalState).toBe('online');
    expect(router.internetStatus).toBe('online');
    expect(router.wireGuardStatus).toBe('online');
    expect(router.isOnline).toBe(true);
    expect(router.apiReachable).toBeNull();
    expect(router.lastHeartbeatAt).toBeTruthy();
    expect(router.lastPollAt).toBeTruthy();
    expect(router.lastConfigurationVerifiedAt).toBeTruthy();
    expect(router.routerOsVersion).toBe('7.19');
    expect(router.model).toBe('RB2011UiAS-2HnD');
    expect(router.activeUsers).toBeNull();
  });

  test('recent authenticated heartbeat reports internet online separately from a missing tunnel', async () => {
    const now = Date.now();
    db.execute.mockResolvedValueOnce([[
      { router_id: 'RT-HEARTBEAT', router_name: 'Heartbeat only', setup_status: 'configured', status: 'offline',
        last_heartbeat_at: new Date(now - 20_000).toISOString(), last_poll_at: null, setup_completed_at: null,
        total_users: 0, active_users: 0 }
    ]]);
    wireguardService.getWireGuardPeers.mockResolvedValue({ success: true, runtimeAvailable: true, peers: [] });

    const res = response();
    await controller.getAllRoutersStatus({}, res);
    const router = res.body.routers[0];
    expect(router.internetStatus).toBe('online');
    expect(router.isOnline).toBe(true);
    expect(router.operationalState).toBe('degraded');
    expect(router.wireGuardStatus).toBe('offline');
  });

  test('live RouterOS endpoint returns 503 when verified telemetry is unavailable', async () => {
    mikrotikService.getFullRouterStatusViaHostAgent.mockResolvedValue({
      success: false, status: { managementReachable: false, error: 'connection refused' }
    });
    const res = response();
    await controller.getRouterLiveStatus({ params: { routerID: 'RT-3' } }, res);
    expect(res.statusCode).toBe(503);
    expect(res.body.success).toBe(false);
    expect(res.body.message).toBe('connection refused');
    expect(mikrotikService.getFullRouterStatusViaHostAgent).toHaveBeenCalledWith('RT-3');
    expect(mikrotikService.getFullRouterStatus).not.toHaveBeenCalled();
  });

  test('live RouterOS endpoint returns telemetry obtained through the host agent', async () => {
    mikrotikService.getFullRouterStatusViaHostAgent.mockResolvedValue({
      success: true,
      status: { routerID: 'RT-4', managementReachable: true, identity: 'shop-router', version: '7.19', activeUsers: 2 }
    });
    const res = response();
    await controller.getRouterLiveStatus({ params: { routerID: 'RT-4' } }, res);
    expect(res.statusCode).toBe(200);
    expect(res.body).toEqual({ success: true, status: expect.objectContaining({
      routerID: 'RT-4', managementReachable: true, version: '7.19'
    }) });
    expect(mikrotikService.getFullRouterStatusViaHostAgent).toHaveBeenCalledWith('RT-4');
    expect(mikrotikService.getFullRouterStatus).not.toHaveBeenCalled();
  });
});
