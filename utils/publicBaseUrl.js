const DEFAULT_PUBLIC_BASE_URL = 'https://pure-hotbando.onrender.com';

function getPublicBaseUrl(env = process.env) {
    const configured = String(env.PUBLIC_BASE_URL || env.APP_URL || DEFAULT_PUBLIC_BASE_URL).trim();
    return configured.replace(/\/+$/, '');
}

module.exports = { DEFAULT_PUBLIC_BASE_URL, getPublicBaseUrl };
