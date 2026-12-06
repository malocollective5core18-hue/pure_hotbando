jest.mock('../config/database', () => ({
    query: jest.fn(async () => [[], []])
}));

const db = require('../config/database');
const Location = require('../models/Location');

describe('location aggregate query shapes for PostgreSQL', () => {
    beforeEach(() => db.query.mockClear());

    test.each([
        ['getLocationWithDetails', (model) => model.getLocationWithDetails(4)],
        ['getAllWithStats', (model) => model.getAllWithStats()],
        ['getLocationsByFranchiseOwner', (model) => model.getLocationsByFranchiseOwner(9)]
    ])('%s selects location and related labels without invalid outer grouping', async (_name, run) => {
        const model = Location;
        await run(model);

        const sql = db.query.mock.calls[0][0];
        expect(sql).toContain('LEFT JOIN (');
        expect(sql).toContain('GROUP BY location_id');
        expect(sql).not.toMatch(/GROUP BY\s+l\.id\b/i);
        expect(sql).toContain('COALESCE(router_stats.router_count, 0)');
        expect(sql).toContain('COALESCE(user_stats.total_users, 0)');
    });

    test('aggregates router and user statistics independently to avoid join fan-out', async () => {
        const model = Location;
        await model.getAllWithStats();

        const sql = db.query.mock.calls[0][0];
        expect(sql).toMatch(/FROM mikrotiks\s+GROUP BY location_id/i);
        expect(sql).toMatch(/FROM users\s+GROUP BY location_id/i);
        expect(sql).not.toMatch(/LEFT JOIN users usr ON l\.id = usr\.location_id/i);
    });
});
