/** Apply the PostgreSQL schema to local PostgreSQL or Supabase. */
require('dotenv').config();
const fs = require('fs');
const path = require('path');
const { Pool } = require('pg');

if (!process.env.DATABASE_URL && !process.env.DB_HOST) {
    throw new Error('Set DATABASE_URL (Supabase Connect string) or DB_HOST/DB_NAME/DB_USER/DB_PASSWORD first.');
}
const timezone = process.env.DB_SESSION_TIMEZONE || 'Africa/Dar_es_Salaam';
if (!/^[A-Za-z_]+(?:\/[A-Za-z0-9_+\-]+)*$/.test(timezone)) throw new Error('Invalid DB_SESSION_TIMEZONE');

const pool = new Pool(process.env.DATABASE_URL ? {
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.DB_SSL === 'true' ? { rejectUnauthorized: process.env.DB_SSL_REJECT_UNAUTHORIZED !== 'false' } : undefined,
    options: `-c timezone=${timezone}`,
} : {
    host: process.env.DB_HOST,
    port: Number(process.env.DB_PORT || 5432),
    database: process.env.DB_NAME || 'hotbando',
    user: process.env.DB_USER || 'postgres',
    password: process.env.DB_PASSWORD,
    options: `-c timezone=${timezone}`,
});

(async () => {
    const client = await pool.connect();
    try {
        const schema = fs.readFileSync(path.join(__dirname, 'schema.postgres.sql'), 'utf8');
        await client.query(schema);
        const { rows } = await client.query("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY table_name");
        console.log(`PostgreSQL schema applied. Found ${rows.length} public tables.`);
    } finally {
        client.release();
        await pool.end();
    }
})().catch(async (error) => {
    console.error('PostgreSQL schema setup failed:', error.message);
    await pool.end().catch(() => {});
    process.exitCode = 1;
});
