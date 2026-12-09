'use strict';

const STATUS_ERRORS = {
    timeout: { code: 'ROUTER_API_TIMEOUT', message: 'RouterOS management API timed out.' },
    network_unreachable: { code: 'ROUTER_NETWORK_UNREACHABLE', message: 'Router network is unreachable from the application server.' },
    connection_refused: { code: 'ROUTER_CONNECTION_REFUSED', message: 'The router refused the management API connection.' },
    authentication_failure: { code: 'ROUTER_API_AUTHENTICATION_FAILED', message: 'RouterOS rejected the stored management credentials.' },
    credentials_missing: { code: 'ROUTER_API_CREDENTIALS_MISSING', message: 'Router management credentials are not configured.' },
    router_not_found: { code: 'ROUTER_NOT_FOUND', message: 'The router record was not found.' },
    invalid_response: { code: 'ROUTER_API_INVALID_RESPONSE', message: 'RouterOS returned incomplete or invalid status data.' },
    router_unavailable: { code: 'ROUTER_API_UNAVAILABLE', message: 'RouterOS management API is unavailable.' }
};

function errorChain(error) {
    const items = [];
    const seen = new Set();
    let current = error;
    while (current && typeof current === 'object' && !seen.has(current) && items.length < 6) {
        seen.add(current);
        items.push(current);
        current = current.cause;
    }
    return items;
}

function classifyRouterStatusError(error) {
    const chain = errorChain(error);
    const codes = chain.map(item => String(item.code || item.errno || '').toUpperCase());
    const messages = chain.map(item => String(item.message || '')).join(' ');
    const typed = new Set(codes);
    let category = 'router_unavailable';

    if (typed.has('HB-MIKROTIK-MALFORMED-RESPONSE')) category = 'invalid_response';
    else if (typed.has('HB-MIKROTIK-OPERATION-TIMEOUT') || typed.has('HB-MIKROTIK-WRITE-TIMEOUT') ||
        ['ETIMEDOUT', 'ESOCKETTIMEDOUT', 'SOCKTMOUT'].some(code => typed.has(code)) || /connect-timeout|timed?\s*out|timeout/i.test(messages)) category = 'timeout';
    else if (['ENETUNREACH', 'EHOSTUNREACH', 'EAI_AGAIN', 'ENOTFOUND'].some(code => typed.has(code))) category = 'network_unreachable';
    else if (typed.has('ECONNREFUSED')) category = 'connection_refused';
    else if (/router .+ not found in database/i.test(messages)) category = 'router_not_found';
    else if (/password is not configured|credentials? (are|is) not configured/i.test(messages)) category = 'credentials_missing';
    else if (/authentication|login failed|cannot log in|not authorized|invalid user|bad password|credential rejected/i.test(messages)) category = 'authentication_failure';

    return { category, ...STATUS_ERRORS[category] };
}

module.exports = { classifyRouterStatusError };
