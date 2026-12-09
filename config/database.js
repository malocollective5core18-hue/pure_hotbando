/**
 * PostgreSQL connection layer for local PostgreSQL and Supabase.
 *
 * The application was originally written for mysql2. This adapter preserves
 * the small mysql2 result/transaction surface used by the application while
 * converting the supported common SQL syntax. Keep dialect-specific queries
 * explicit in PostgreSQL and extend the translator only with regression tests.
 */
const { Pool } = require('pg');
const logger = require('../utils/logger');

function resolveConnectionString(env = process.env) {
    if (!env.DATABASE_URL) return undefined;
    const url = new URL(env.DATABASE_URL);
    const sslMode = String(env.DB_SSLMODE || '').toLowerCase();
    if (sslMode && !url.searchParams.has('sslmode')) url.searchParams.set('sslmode', sslMode);
    // pg-connection-string currently treats `require` like `verify-full` unless
    // libpq compatibility is enabled. Supabase's documented require mode
    // encrypts traffic but does not validate the certificate chain.
    if (url.searchParams.get('sslmode') === 'require' && !url.searchParams.has('uselibpqcompat')) {
        url.searchParams.set('uselibpqcompat', 'true');
    }
    return url.toString();
}

const connectionString = resolveConnectionString();
const sessionTimezone = process.env.DB_SESSION_TIMEZONE || 'Africa/Dar_es_Salaam';
if (!/^[A-Za-z_]+(?:\/[A-Za-z0-9_+\-]+)*$/.test(sessionTimezone)) throw new Error('Invalid DB_SESSION_TIMEZONE');

function resolveSslOptions(env = process.env) {
    const sslMode = String(env.DB_SSLMODE || '').toLowerCase();
    const sslRequired = env.DB_SSL === 'true' || ['require', 'verify-ca', 'verify-full'].includes(sslMode);
    if (!sslRequired) return undefined;
    return {
        // `require` means encrypt the connection. Certificate verification is
        // enabled by default; only disable it when explicitly requested.
        rejectUnauthorized: env.DB_SSL_REJECT_UNAUTHORIZED !== 'false',
    };
}

const pool = new Pool({
    ...(connectionString ? { connectionString } : {
        host: process.env.DB_HOST || 'localhost',
        port: Number(process.env.DB_PORT || 5432),
        user: process.env.DB_USER || 'postgres',
        password: process.env.DB_PASSWORD || '',
        database: process.env.DB_NAME || 'hotbando',
    }),
    max: Number(process.env.DB_POOL_SIZE || 10),
    idleTimeoutMillis: Number(process.env.DB_IDLE_TIMEOUT_MS || 30000),
    connectionTimeoutMillis: Number(process.env.DB_CONNECT_TIMEOUT_MS || 10000),
    ssl: connectionString ? undefined : resolveSslOptions(),
    application_name: 'hotbando',
    options: `-c timezone=${sessionTimezone}`,
});

function splitArguments(source) {
    const out = []; let depth = 0, quote = null, start = 0;
    for (let i = 0; i < source.length; i++) {
        const c = source[i];
        if (quote) { if (c === quote && source[i + 1] === quote) i++; else if (c === quote) quote = null; continue; }
        if (c === "'" || c === '"') { quote = c; continue; }
        if (c === '(') depth++;
        else if (c === ')') depth--;
        else if (c === ',' && depth === 0) { out.push(source.slice(start, i).trim()); start = i + 1; }
    }
    out.push(source.slice(start).trim()); return out;
}

function rewriteMysqlFunctions(sql) {
    const names = new Set(['DATE_ADD', 'DATE_SUB', 'TIMESTAMPDIFF', 'IF', 'JSON_EXTRACT', 'JSON_UNQUOTE', 'JSON_CONTAINS', 'DATE_FORMAT', 'MONTH', 'YEAR']);
    let out = '';
    for (let i = 0; i < sql.length;) {
        const match = /^[A-Za-z_][A-Za-z0-9_]*/.exec(sql.slice(i));
        if (!match) { out += sql[i++]; continue; }
        const name = match[0], upper = name.toUpperCase();
        let open = i + name.length;
        while (/\s/.test(sql[open] || '')) open++;
        if (!names.has(upper) || sql[open] !== '(') { out += name; i += name.length; continue; }
        let depth = 1, quote = null, end = open + 1;
        for (; end < sql.length && depth; end++) {
            const c = sql[end];
            if (quote) { if (c === quote && sql[end + 1] === quote) end++; else if (c === quote) quote = null; continue; }
            if (c === "'" || c === '"') quote = c;
            else if (c === '(') depth++;
            else if (c === ')') depth--;
        }
        if (depth) { out += name; i += name.length; continue; }
        const args = splitArguments(sql.slice(open + 1, end - 1));
        const a = args.map((arg) => rewriteMysqlFunctions(arg));
        let replacement = `${name}(${a.join(', ')})`;
        if ((upper === 'DATE_ADD' || upper === 'DATE_SUB') && args.length === 2) {
            const iv = /^INTERVAL\s+(.+?)\s+(SECOND|MINUTE|HOUR|DAY|WEEK|MONTH|YEAR)$/i.exec(args[1]);
            if (iv) replacement = `(${a[0]} ${upper === 'DATE_ADD' ? '+' : '-'} (${iv[1]} * INTERVAL '1 ${iv[2].toLowerCase()}'))`;
        } else if (upper === 'TIMESTAMPDIFF' && args.length === 3) {
            const seconds = { SECOND: 1, MINUTE: 60, HOUR: 3600, DAY: 86400, WEEK: 604800 };
            const unit = args[0].replace(/^['"]|['"]$/g, '').toUpperCase();
            if (seconds[unit]) replacement = `TRUNC(EXTRACT(EPOCH FROM (${a[2]} - ${a[1]})) / ${seconds[unit]})::bigint`;
        } else if (upper === 'IF' && args.length === 3) {
            replacement = `(CASE WHEN ${a[0]} THEN ${a[1]} ELSE ${a[2]} END)`;
        } else if (upper === 'JSON_UNQUOTE' && args.length === 1) {
            const nested = /^JSON_EXTRACT\s*\(\s*([\s\S]+?)\s*,\s*'\$\.([^']+)'\s*\)$/i.exec(args[0]);
            if (nested) replacement = `(${nested[1]}::jsonb #>> '{${nested[2].replace(/\./g, ',')}}')`;
        } else if (upper === 'JSON_EXTRACT' && args.length === 2) {
            const path = /^'\$\.([^']+)'$/.exec(args[1]);
            if (path) replacement = `(${a[0]}::jsonb #> '{${path[1].replace(/\./g, ',')}}')`;
        } else if (upper === 'JSON_CONTAINS' && args.length === 2) {
            replacement = `(${a[0]} @> (${a[1]})::jsonb)`;
        } else if (upper === 'DATE_FORMAT' && args.length === 2) {
            const format = /^'((?:[^']|'')*)'$/.exec(args[1]);
            if (format) {
                const mapping = { Y: 'YYYY', y: 'YY', m: 'MM', c: 'FMMM', d: 'DD', e: 'FMDD', H: 'HH24', h: 'HH12', I: 'HH12', i: 'MI', s: 'SS', f: 'US', p: 'AM', '%': '%' };
                const pgFormat = format[1].replace(/%([YymcdeHhIisfp%])/g, (_, code) => mapping[code]);
                replacement = `TO_CHAR(${a[0]}, '${pgFormat}')`;
            }
        } else if ((upper === 'MONTH' || upper === 'YEAR') && args.length === 1) {
            replacement = `EXTRACT(${upper} FROM ${a[0]})::integer`;
        }
        out += replacement; i = end;
    }
    return out;
}

function rewriteSql(sql, params = []) {
    if (typeof sql !== 'string') throw new TypeError('SQL must be a string');
    // Expand mysql2's object form (`INSERT ... SET ?`, `UPDATE ... SET ?`).
    if (!Array.isArray(params) && params && typeof params === 'object') params = [params];
    params = params || [];
    let objectParameterCount = 0;
    const setObject = /^(\s*INSERT\s+INTO\s+[\w.]+)\s+SET\s+\?(.*)$/is.exec(sql);
    const updateObject = /^(\s*UPDATE\s+[\w.]+\s+)SET\s+\?(\s+WHERE\b.*)$/is.exec(sql);
    if (setObject || updateObject) {
        if (!params.length || !params[0] || Array.isArray(params[0]) || typeof params[0] !== 'object') {
            throw new TypeError('MySQL SET ? query requires a values object');
        }
        const object = params[0];
        const keys = Object.keys(object);
        if (!keys.length) throw new TypeError('Cannot persist an empty values object');
        if (keys.some((key) => !/^[A-Za-z_][A-Za-z0-9_$]*$/.test(key))) throw new TypeError('Unsafe SQL column key in SET object');
        const values = Object.values(object);
        objectParameterCount = values.length;
        if (setObject) {
            const columns = keys.join(', ');
            const slots = keys.map((_, i) => `$${i + 1}`).join(', ');
            sql = `${setObject[1]} (${columns}) VALUES (${slots})${setObject[2]}`;
            params = [...values, ...params.slice(1)];
        } else {
            const clauses = keys.map((key, i) => `${key} = $${i + 1}`).join(', ');
            sql = `${updateObject[1]}SET ${clauses}${updateObject[2]}`;
            params = [...values, ...params.slice(1)];
        }
    }
    let out = '';
    let state = 'normal';
    let parameter = objectParameterCount;
    for (let i = 0; i < sql.length; i++) {
        const c = sql[i], n = sql[i + 1];
        if (state === 'single') {
            out += c;
            if (c === "'" && n === "'") { out += n; i++; }
            else if (c === "'") state = 'normal';
            continue;
        }
        if (state === 'double') {
            // MySQL uses double quotes for string literals in this codebase.
            out += c === '"' ? "'" : c;
            if (c === '"' && n === '"') { out += "'"; i++; }
            else if (c === '"') state = 'normal';
            continue;
        }
        if (state === 'backtick') {
            if (c === '`') { out += '"'; state = 'normal'; }
            else out += c;
            continue;
        }
        if (state === 'line') { out += c; if (c === '\n') state = 'normal'; continue; }
        if (state === 'block') { out += c; if (c === '*' && n === '/') { out += n; i++; state = 'normal'; } continue; }
        if (c === "'") { state = 'single'; out += c; continue; }
        if (c === '"') { state = 'double'; out += "'"; continue; }
        if (c === '`') { state = 'backtick'; out += '"'; continue; }
        if (c === '-' && n === '-') { state = 'line'; out += c + n; i++; continue; }
        if (c === '/' && n === '*') { state = 'block'; out += c + n; i++; continue; }
        const reservedUser = /^user\b/i.exec(sql.slice(i));
        if (reservedUser) { out += '"user"'; i += reservedUser[0].length - 1; continue; }
        if (c === '?') { out += `$${++parameter}`; continue; }
        out += c;
    }
    out = out.replace(/\bIFNULL\s*\(/gi, 'COALESCE(')
        .replace(/\bNOW\s*\(\s*\)/gi, 'CURRENT_TIMESTAMP')
        .replace(/\bCURDATE\s*\(\s*\)/gi, 'CURRENT_DATE')
        .replace(/\bUNIX_TIMESTAMP\s*\(\s*\)/gi, 'EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::bigint')
        .replace(/\bINSERT\s+IGNORE\s+INTO\b/gi, 'INSERT INTO');
    out = rewriteMysqlFunctions(out);
    // INSERT IGNORE means skip only rows violating a unique/exclusion key.
    // ON CONFLICT has to be expressed at the callsite because the correct
    // unique key differs by table. Silently guessing would hide data conflicts.
    if (/\bON\s+DUPLICATE\s+KEY\s+UPDATE\b/i.test(out)) {
        throw new Error('Unsupported MySQL upsert: replace with an explicit PostgreSQL ON CONFLICT clause');
    }
    if (/\bINSERT\s+INTO\b/i.test(out) && !/\bRETURNING\b/i.test(out)) {
        const conflict = /INSERT\s+IGNORE\s+INTO/i.test(sql) ? ' ON CONFLICT DO NOTHING' : '';
        out = out.replace(/;?\s*$/, `${conflict} RETURNING id`);
    }
    return { text: out, values: params };
}

function metadata(result) {
    return { affectedRows: result.rowCount, rowCount: result.rowCount, insertId: result.rows?.[0]?.id ?? undefined, command: result.command };
}

async function run(client, sql, params = []) {
    const query = rewriteSql(sql, params);
    const result = await client.query(query.text, query.values);
    return /^\s*(SELECT|WITH)\b/i.test(sql) ? [result.rows, result.fields] : [metadata(result), result.fields];
}

const db = {
    query: (sql, params) => run(pool, sql, params),
    execute: (sql, params) => run(pool, sql, params),
    async getConnection() {
        const client = await pool.connect();
        return {
            query: (sql, params) => run(client, sql, params),
            execute: (sql, params) => run(client, sql, params),
            beginTransaction: () => client.query('BEGIN'),
            commit: () => client.query('COMMIT'),
            rollback: () => client.query('ROLLBACK'),
            release: () => client.release(),
        };
    },
    end: () => pool.end(),
    pool,
    rewriteSql,
    resolveSslOptions,
    resolveConnectionString,
};

pool.query('SELECT 1').then(() => logger.info('PostgreSQL database connected successfully'))
    .catch((error) => logger.error('PostgreSQL database connection failed', { message: error.message }));

module.exports = db;
