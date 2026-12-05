'use strict';

require('dotenv').config();
const bcrypt = require('bcryptjs');
const db = require('../config/database');
const { validatePassword } = require('../utils/authSecurity');

async function createFirstSuperuser() {
  if (process.env.BOOTSTRAP_ADMIN_CONFIRM !== 'CREATE_SUPER_ADMIN') {
    throw new Error('Explicit confirmation is required: BOOTSTRAP_ADMIN_CONFIRM=CREATE_SUPER_ADMIN');
  }
  const { BOOTSTRAP_ADMIN_EMAIL: emailRaw, BOOTSTRAP_ADMIN_NAME: nameRaw, BOOTSTRAP_ADMIN_PHONE: phone, BOOTSTRAP_ADMIN_PASSWORD: password } = process.env;
  const email = String(emailRaw || '').trim().toLowerCase();
  const name = String(nameRaw || '').trim();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !name || !phone || !validatePassword(password)) {
    throw new Error('Provide a valid admin name, email, phone, and unique password (12-72 UTF-8 bytes).');
  }

  const [admins] = await db.execute("SELECT id FROM users WHERE role IN ('admin', 'super_admin') LIMIT 1");
  if (admins.length) throw new Error('An administrator already exists; first-admin bootstrap is disabled.');
  const hash = await bcrypt.hash(password, 12);
  await db.execute(
    `INSERT INTO users (name, phone_number, email, password, role, is_active, is_verified, created_at, updated_at)
     VALUES (?, ?, ?, ?, 'super_admin', 1, 1, NOW(), NOW())`,
    [name, phone, email, hash]
  );
  console.log('First super-admin account created. Remove the bootstrap secret from the environment.');
}

createFirstSuperuser()
  .catch((error) => {
    console.error(`Super-admin bootstrap failed: ${error.message}`);
    process.exitCode = 1;
  })
  .finally(async () => {
    try { await db.end(); } catch (_) { /* pool may not have initialized */ }
  });
