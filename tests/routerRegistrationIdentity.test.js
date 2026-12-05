jest.mock('../config/database', () => ({ execute: jest.fn() }));
jest.mock('../utils/mikrotik', () => ({ getRouterConnection: jest.fn() }));
jest.mock('../utils/logger', () => ({ info: jest.fn(), warn: jest.fn(), error: jest.fn() }));
jest.mock('../utils/encryption', () => ({ encrypt: value => `enc:${value}` }));

const db = require('../config/database');
const { registerVerifiedRouter } = require('../utils/routerManager');
const { normalizeSerial, routerIdFromSerial } = require('../utils/routerIdentity');

describe('verified physical router registration', () => {
    let routers;
    let insertId;

    beforeEach(() => {
        jest.clearAllMocks();
        routers = [];
        insertId = 1;
        db.execute.mockImplementation(async (sql, params = []) => {
            if (/^SELECT \* FROM mikrotiks WHERE router_id/.test(sql)) {
                return [routers.filter(row => row.router_id === params[0]).slice(0, 2)];
            }
            if (/^SELECT \* FROM mikrotiks WHERE serial_number =/.test(sql)) {
                return [routers.filter(row => row.serial_number === params[0]).slice(0, 2)];
            }
            if (/^SELECT \* FROM mikrotiks WHERE UPPER\(REGEXP_REPLACE/.test(sql)) {
                return [routers.filter(row => normalizeSerial(row.serial_number) === params[0]).slice(0, 2)];
            }
            if (/^SELECT id, serial_number_normalized FROM mikrotiks WHERE router_id/.test(sql)) {
                return [routers.filter(row => row.router_id === params[0]).slice(0, 2)];
            }
            if (/^SELECT id, router_id, serial_number_normalized FROM mikrotiks WHERE host/.test(sql)) {
                return [routers.filter(row => row.host === params[0])];
            }
            if (/^INSERT INTO mikrotiks/.test(sql)) {
                const [router_id, router_name, host, port, user, password, ssid, serial_number, model, firmware] = params;
                const row = { id: insertId++, router_id, router_name, host, port, user, password, ssid, serial_number, serial_number_normalized: normalizeSerial(serial_number), model, firmware_version: firmware };
                routers.push(row);
                return [{ insertId: row.id }];
            }
            if (/^UPDATE mikrotiks SET/.test(sql)) {
                const [, host, , , password, , serial_number, model, firmware, id] = params;
                const row = routers.find(item => item.id === id);
                if (row) Object.assign(row, { host, password, serial_number, serial_number_normalized: normalizeSerial(serial_number), model, firmware_version: firmware });
                return [{ affectedRows: row ? 1 : 0 }];
            }
            throw new Error(`Unexpected DB statement: ${sql}`);
        });
    });

    test('same verified serial resolves to the same stable record across setup retries', async () => {
        const first = await registerVerifiedRouter({ serialNumber: 'AB:12 34', host: '192.0.2.10', password: 'pw' });
        const second = await registerVerifiedRouter({ serialNumber: 'AB1234', host: '192.0.2.10', password: 'pw2' });

        expect(first.success).toBe(true);
        expect(second.success).toBe(true);
        expect(first.data.routerID).toBe(routerIdFromSerial('AB:12 34'));
        expect(second.data.routerID).toBe(first.data.routerID);
        expect(routers).toHaveLength(1);
        expect(routers[0].password).toBe('enc:pw2');
    });

    test('router ID belonging to another physical serial is rejected without mutation', async () => {
        routers.push({ id: 9, router_id: 'RT-OWNER', serial_number: 'SERIAL-A', serial_number_normalized: 'SERIAL-A', host: '192.0.2.9' });

        const result = await registerVerifiedRouter({
            expectedRouterID: 'RT-OWNER', serialNumber: 'SERIAL-B', host: '192.0.2.10', password: 'pw'
        });

        expect(result).toMatchObject({ success: false, code: 'ROUTER_IDENTITY_CONFLICT' });
        expect(routers).toHaveLength(1);
        expect(db.execute.mock.calls.some(([sql]) => /^UPDATE mikrotiks/.test(sql))).toBe(false);
        expect(db.execute.mock.calls.some(([sql]) => /^INSERT INTO mikrotiks/.test(sql))).toBe(false);
    });

    test('host assigned to a different physical router is rejected without overwrite', async () => {
        routers.push({ id: 9, router_id: 'RT-OWNER', serial_number: 'SERIAL-A', serial_number_normalized: 'SERIAL-A', host: '192.0.2.10' });

        const result = await registerVerifiedRouter({ serialNumber: 'SERIAL-B', host: '192.0.2.10', password: 'pw' });

        expect(result).toMatchObject({ success: false, code: 'ROUTER_IDENTITY_CONFLICT' });
        expect(routers[0].serial_number).toBe('SERIAL-A');
        expect(db.execute.mock.calls.some(([sql]) => /^INSERT INTO mikrotiks/.test(sql))).toBe(false);
    });

    test('registration cannot fall back to a random ID without verified hardware identity', async () => {
        const result = await registerVerifiedRouter({ routerID: 'router-123-random', host: '192.0.2.10' });
        expect(result.success).toBe(false);
        expect(db.execute).not.toHaveBeenCalled();
    });
});
