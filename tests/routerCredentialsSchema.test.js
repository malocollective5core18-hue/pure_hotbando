jest.mock('pg', () => ({
    Pool: class {
        on() {}
        query() { return Promise.resolve({ rows: [] }); }
        connect() { return Promise.resolve({ query: jest.fn(), release: jest.fn() }); }
        end() { return Promise.resolve(); }
    }
}));
jest.mock('../utils/encryption', () => ({ encrypt: (value) => `encrypted:${value}`, decrypt: (value) => value }));
jest.mock('../services/routerProvisioningSessions', () => ({ hashToken: (value) => `hash:${value}` }));

const { insertCredentialSet } = require('../services/routerCredentials');
const { rewriteSql } = require('../config/database');

describe('router credential PostgreSQL schema contract', () => {
    test('inserts against router_id primary key without assuming an id column', async () => {
        const execute = jest.fn().mockResolvedValue([{ affectedRows: 1 }]);
        const connection = { execute };
        const credentials = {
            heartbeatToken: 'heartbeat-secret',
            pollToken: 'poll-secret',
            managementToken: 'management-secret',
            configMacKey: 'mac-key'
        };

        await insertCredentialSet(connection, 'router-1', credentials);

        const [sql, values] = execute.mock.calls[0];
        const query = rewriteSql(sql, values);
        expect(query.text).toMatch(/INSERT INTO router_credentials/);
        expect(query.text).toMatch(/RETURNING router_id$/);
        expect(query.text).not.toMatch(/RETURNING id$/);
        expect(query.values[0]).toBe('router-1');
        expect(query.values).toHaveLength(8);
    });
});
