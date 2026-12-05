const { DEFAULT_PUBLIC_BASE_URL, getPublicBaseUrl } = require('../utils/publicBaseUrl');

describe('customer-facing public app URL', () => {
    test('defaults to the Render service domain', () => {
        expect(getPublicBaseUrl({})).toBe('https://pure-hotbando.onrender.com');
        expect(DEFAULT_PUBLIC_BASE_URL).toBe('https://pure-hotbando.onrender.com');
    });

    test('PUBLIC_BASE_URL takes priority and trailing slashes are removed', () => {
        expect(getPublicBaseUrl({ PUBLIC_BASE_URL: 'https://app.example.test///', APP_URL: 'https://fallback.test' }))
            .toBe('https://app.example.test');
    });

    test('APP_URL is used when PUBLIC_BASE_URL is unset', () => {
        expect(getPublicBaseUrl({ APP_URL: 'https://app.example.test/' })).toBe('https://app.example.test');
    });
});
