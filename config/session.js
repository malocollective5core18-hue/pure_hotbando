'use strict';

const crypto = require('crypto');
const { sessionCookieOptions } = require('../utils/authSecurity');

// Stable for the life of a development process; production must always set
// SESSION_SECRET through its secret manager before application startup.
const developmentSecret = crypto.randomBytes(64).toString('hex');

function sessionOptions(store, env = process.env) {
  return {
    name: 'hotbando.sid',
    secret: env.SESSION_SECRET || developmentSecret,
    store,
    resave: false,
    saveUninitialized: false,
    cookie: sessionCookieOptions(env)
  };
}

module.exports = { sessionOptions };
