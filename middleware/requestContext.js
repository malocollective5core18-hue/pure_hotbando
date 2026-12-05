const { randomUUID } = require('crypto');

/** Attach a server-generated identifier to every HTTP request and response. */
function requestContext(req, res, next) {
    req.requestId = randomUUID();
    res.setHeader('X-Request-ID', req.requestId);
    next();
}

module.exports = requestContext;
