/**
 * Sandrinha Películas 3D — Server Express (híbrido e endurecido)
 *
 * ✅ Recursos principais
 *  - /api/auth/login | logout | me
 *  - /api/auth/register (apenas DEV)
 *  - /api/products (lê products.json)
 *  - /api/contact (envia e-mail via SMTP: Resend/SES/qualquer SMTP)
 *
 * 🔐 Endurecimento de segurança
 *  - CORS restrito por ALLOWED_ORIGINS
 *  - Cookies HttpOnly + SameSite=Lax (+ Secure em produção)
 *  - Headers de segurança (CSP, HSTS em prod, X-Frame-Options etc.)
 *  - Rate limit global e específico para /api/auth/login
 *
 * 🗄️ Persistência
 *  - SQLite (usuarios, sessions)
 *
 * 📦 Dependências sugeridas:
 *  npm i express sqlite3 bcrypt uuid cookie-parser cors nodemailer express-rate-limit
 *  npm i -D nodemon
 */

// ------------------------
// Bootstrap & Config
// ------------------------
// Carrega variáveis de ambiente a partir de um arquivo .env quando o módulo dotenv estiver presente.
// Em ambientes onde a dependência não está instalada, envolvemos o require em um try/catch para
// evitar falha imediata do servidor. As variáveis padrão definidas abaixo serão utilizadas
// quando dotenv não estiver presente.
try {
  // eslint-disable-next-line global-require
  require('dotenv').config();
} catch (_err) {
  // dotenv não está instalado; prosseguimos com as configurações padrão
}
const fs = require('fs');
const path = require('path');
const http = require('http');
const express = require('express');
// Use MySQL instead of SQLite.  We import the promise based client
// from mysql2.  The code falls back to SQLite in the original version,
// but for this migration we completely remove sqlite3 usage and
// operate against a MySQL database.  The connection details are
// configurable via environment variables (see below).
const mysql = require('mysql2/promise');
const bcrypt = require('bcrypt');
const { v4: uuidv4 } = require('uuid');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const nodemailer = require('nodemailer');

// Optional Redis client for session storage.  When the redis package is
// available and the REDIS_URL environment variable is provided, the
// server will store session state in Redis instead of the MySQL
// `sessions` table.  Redis provides in‑memory storage with TTL
// support, offering improved performance and scalability compared to
// storing sessions in the database.  If Redis is unavailable or the
// connection fails, the code gracefully falls back to the MySQL
// implementation.  To configure Redis, set REDIS_URL, e.g.
// REDIS_URL=redis://user:pass@localhost:6379/0
let redisClient = null;
try {
  const redis = require('redis');
  // Use the REDIS_URL env var if provided.  Otherwise rely on the
  // default host/port used by redis.createClient().  The URL may
  // include credentials and database index.  See
  // https://github.com/redis/node-redis for details.
  const redisUrl = process.env.REDIS_URL;
  redisClient = redis.createClient({ url: redisUrl || undefined });
  // Log connection errors but do not throw.  If Redis cannot
  // connect, redisClient will remain a working stub (commands return
  // rejected promises) and the session functions will fall back to
  // MySQL storage.  Note: node‑redis v4 emits errors on the client.
  redisClient.on('error', (err) => {
    console.warn('Redis client error:', err);
  });
  redisClient.connect().catch((err) => {
    console.warn('Redis connection failed:', err);
    redisClient = null;
  });
} catch (_err) {
  // redis module not installed; fallback to database sessions
  redisClient = null;
}
// Optional dependencies: helmet and express-rate-limit may not be installed in all environments.
// We attempt to require them gracefully; if unavailable, fall back to local implementations.
let helmet;
let rateLimit;
// Import ipKeyGenerator helper when available. This helper normalizes IPv6 addresses
// to avoid bypassing rate limits on dual stack systems. If express-rate-limit
// is not installed or the helper is unavailable, we fall back to a simple
// function that returns req.ip. See https://express-rate-limit.github.io/ERR_ERL_KEY_GEN_IPV6/
let ipKeyGenerator;
try {
  helmet = require('helmet');
} catch (_e) {
  helmet = null;
}
try {
  rateLimit = require('express-rate-limit');
  // Destructure ipKeyGenerator from express-rate-limit if available.  If the
  // module does not define it (older versions), fall back to a function
  // returning req.ip.
  if (typeof rateLimit.ipKeyGenerator === 'function') {
    ipKeyGenerator = rateLimit.ipKeyGenerator;
  } else if (rateLimit && typeof require('express-rate-limit').ipKeyGenerator === 'function') {
    // Some versions expose the helper on the module itself
    ipKeyGenerator = require('express-rate-limit').ipKeyGenerator;
  }
} catch (_e) {
  rateLimit = null;
}
// Fallback for ipKeyGenerator when express-rate-limit is not available or
// does not export the helper. Using req.ip directly for IPv4/IPv6, but this
// may allow IPv6 address variations to bypass limits. It is still better
// than crashing when the module is missing.
if (!ipKeyGenerator) {
  ipKeyGenerator = (req, _res) => req.ip;
}
// Compression can improve performance by sending gzip or Brotli content for
// JSON and HTML responses. We attempt to require it gracefully. If not
// installed, responses are sent uncompressed.
let compression;
try {
  compression = require('compression');
} catch (_e) {
  compression = null;
}
const crypto = require('crypto');

const app = express();
// confiar no IP do proxy reverso (Nginx/Caddy/Cloudflare) para rate limit/req.ip corretos
app.set('trust proxy', 1);

// -----------------------------------------------------------------------------
// Servir arquivos estáticos somente em modo de desenvolvimento
//
// Durante o desenvolvimento é conveniente servir todos os arquivos do diretório
// atual para que assets (HTML, CSS, JS) possam ser acessados diretamente via
// navegador. Entretanto, em produção isso expõe arquivos sensíveis como
// server.js e .env. Para mitigar esse risco, envolvemos a configuração em
// uma verificação de ambiente: apenas quando NODE_ENV !== 'production' a
// aplicação serve estáticos a partir de __dirname. Em ambientes de produção
// recomenda‑se mover os arquivos front‑end para uma pasta pública específica
// (por exemplo, "public") e ajustar a variável PUBLIC_DIR (ver abaixo).
if (process.env.NODE_ENV !== 'production') {
  app.use(express.static(__dirname));
}

// --------------------------------------------------
// Apply gzip/Brotli compression when available
// If the `compression` module is installed, responses (JSON, HTML, JS, CSS) will be compressed,
// improving page load times especially over slower connections. The fallthrough ensures that
// missing dependency does not crash the server.
if (compression) {
  app.use(compression());
}

// --------------------------------------------------
// Request metrics middleware
// Collects duration of each request to compute basic statistics (total, average, p95, p99).
// We limit the stored durations to 1000 to avoid unbounded memory growth.
const metrics = {
  totalRequests: 0,
  durations: [],
};
app.use((req, res, next) => {
  const start = process.hrtime.bigint();
  metrics.totalRequests++;
  res.on('finish', () => {
    const durationMs = Number(process.hrtime.bigint() - start) / 1e6;
    metrics.durations.push(durationMs);
    if (metrics.durations.length > 1000) metrics.durations.shift();
  });
  next();
});

// --------------------------------------------------
// Apply Helmet for sensible defaults if available
// Helmet sets common security headers automatically. When installed, it
// complements our custom headers below. We disable the default
// content security policy here because we already define our own CSP.
if (helmet) {
  app.use(
    helmet({
      contentSecurityPolicy: false,
    })
  );
}

// ------------------------
// Env Vars (com defaults sensatos)
// ------------------------
const NODE_ENV = process.env.NODE_ENV || 'development';
const IS_PROD = NODE_ENV === 'production';
const PORT = Number(process.env.PORT || 3000);
// MySQL connection parameters.  If you run a local MySQL instance,
// set MYSQL_USER, MYSQL_PASSWORD, MYSQL_HOST, MYSQL_PORT and
// MYSQL_DATABASE in your environment.  Reasonable defaults are
// provided for development.  Note: DB_FILE is no longer used.
const MYSQL_HOST = process.env.MYSQL_HOST || 'localhost';
const MYSQL_PORT = Number(process.env.MYSQL_PORT || 3306);
const MYSQL_USER = process.env.MYSQL_USER || 'root';
const MYSQL_PASSWORD = process.env.MYSQL_PASSWORD || '';
const MYSQL_DATABASE = process.env.MYSQL_DATABASE || 'sandrinha';
const SESSION_TTL_HOURS = Number(process.env.SESSION_TTL_HOURS || 24);
const SESSION_COOKIE = process.env.SESSION_COOKIE || 'session_token';
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || 'http://localhost:5173,http://localhost:3000')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

// --------------------------------------------------
// Admin configuration
//
// We support multiple admin accounts.  A list of admin e‑mails can be
// provided via the ADMIN_EMAILS or ADMIN_EMAIL environment variables
// (comma‑separated).  If not provided, we fall back to a sensible
// default which seeds the local admin as well as other accounts used
// during development.  These accounts will automatically receive the
// 'admin' role when the server initializes.
// Lista padrão de e-mails de administradores usados apenas em desenvolvimento local.
// Para evitar exposição de e-mails pessoais ou de ambiente de produção no código
// fonte, limitamos o default a um único endereço genérico. Para definir
// administradores adicionais, utilize as variáveis de ambiente ADMIN_EMAILS
// ou ADMIN_EMAIL, separando endereços por vírgulas.
// Lista padrão de administradores. Durante o desenvolvimento local, esses
// e‑mails serão promovidos automaticamente ao papel de admin. Para
// ambientes de produção, defina ADMIN_EMAILS ou ADMIN_EMAIL no .env
// para controlar explicitamente quem é administrador.
const DEFAULT_ADMIN_EMAILS = ['admin@local', 'Sandrinha@cecilio2025', 'Sergio@cecilio2025', 'Patrick@cecilio2025'];
const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || process.env.ADMIN_EMAIL || DEFAULT_ADMIN_EMAILS.join(','))
  .split(',')
  .map((e) => e.trim())
  .filter(Boolean);

// ----------------------------------------------------------------------
// Refresh token configuration
//
// Refresh tokens allow clients to obtain a new access token without
// requiring the user to re‑authenticate.  They have a long TTL and
// are stored server‑side (Redis or MySQL).  The client stores the
// refresh token in an HttpOnly cookie.  These constants may be
// customized via environment variables.  Access tokens are short
// lived JWT‑like tokens; their TTL is controlled independently.
const REFRESH_TOKEN_TTL_DAYS = parseInt(process.env.REFRESH_TOKEN_TTL_DAYS || '7', 10);
const REFRESH_TOKEN_COOKIE = process.env.REFRESH_TOKEN_COOKIE || 'refresh_token';
const ACCESS_TOKEN_TTL_MINUTES = parseInt(process.env.ACCESS_TOKEN_TTL_MINUTES || '30', 10);

// SMTP genérico (Resend, SES ou outro provedor via SMTP)
const SMTP_HOST = process.env.SMTP_HOST || 'smtp.resend.com';
const SMTP_PORT = Number(process.env.SMTP_PORT || 587);
const SMTP_SECURE = String(process.env.SMTP_SECURE || 'false').toLowerCase() === 'true';
const SMTP_USER = process.env.SMTP_USER || process.env.RESEND_SMTP_USER || process.env.AWS_SES_SMTP_USER || '';
const SMTP_PASS = process.env.SMTP_PASS || process.env.RESEND_SMTP_PASS || process.env.AWS_SES_SMTP_PASS || '';
const MAIL_FROM = process.env.MAIL_FROM || 'no-reply@sandrinhapeliculas3d.com';
const MAIL_TO_CONTACT = process.env.MAIL_TO_CONTACT || 'contato@sandrinhapeliculas3d.com';

// Token secret for signing JWT-like tokens. Define TOKEN_SECRET in .env for production.
const TOKEN_SECRET = process.env.TOKEN_SECRET || 'queiti_dev_secret_key';

// ----------------------------------------------------------------------
// Login brute‑force protection parameters
//
// To prevent brute‑force attacks against the login endpoint, we
// implement account‑specific lockouts on top of the IP/email rate
// limiting already provided.  If a given email address experiences
// more than LOCKOUT_THRESHOLD failed login attempts within
// LOCKOUT_WINDOW_MINUTES, the account is temporarily locked for
// LOCKOUT_DURATION_MINUTES.  These defaults can be overridden
// through environment variables.
const LOCKOUT_THRESHOLD = parseInt(process.env.LOCKOUT_THRESHOLD || '5', 10);
const LOCKOUT_WINDOW_MINUTES = parseInt(process.env.LOCKOUT_WINDOW_MINUTES || '15', 10);
const LOCKOUT_DURATION_MINUTES = parseInt(process.env.LOCKOUT_DURATION_MINUTES || '30', 10);

// In‑memory fallback store for tracking login failures when Redis is
// unavailable.  The structure is a Map keyed by email, with values
// containing { count, firstAttempt, lockedUntil }.  This store is
// reset when the process restarts.  Redis is preferred for
// distributed environments.
const inMemoryLoginFailures = new Map();

/**
 * Increment the failure count for a given email.  If the count
 * exceeds the threshold within the window, a lockout is activated.
 * When Redis is available, we store counts and lockouts in Redis
 * keys with appropriate TTLs.  Otherwise we fall back to the
 * in‑memory map.  This function is called whenever a login attempt
 * fails (either due to unknown user or wrong password).
 *
 * @param {string} email The e‑mail associated with the failed login
 */
async function recordLoginFailure(email) {
  // Normalize email to lower‑case to avoid duplicate keys.
  email = (email || '').toLowerCase();
  if (!email) return;
  if (redisClient) {
    try {
      const failKey = `login_fail:${email}`;
      const count = await redisClient.incr(failKey);
      if (count === 1) {
        // Start the window expiration when the first failure occurs.
        await redisClient.expire(failKey, LOCKOUT_WINDOW_MINUTES * 60);
      }
      if (count >= LOCKOUT_THRESHOLD) {
        // Set a lock key with a TTL.  The presence of this key
        // indicates the account is locked.
        const lockKey = `lock:${email}`;
        await redisClient.setEx(lockKey, LOCKOUT_DURATION_MINUTES * 60, '1');
        // Optionally clear the fail counter to reset after lock
        await redisClient.del(failKey);
      }
    } catch (err) {
      // If Redis fails, fall back to in-memory logic
      console.warn('Redis error in recordLoginFailure, falling back:', err);
      await recordLoginFailureFallback(email);
    }
    return;
  }
  // Fallback: use in-memory map
  await recordLoginFailureFallback(email);
}

/**
 * Fallback implementation for recordLoginFailure when Redis is not
 * available.  Updates an in‑memory map with failure counts and
 * lockout state.  This state resets when the process restarts.
 *
 * @param {string} email
 */
async function recordLoginFailureFallback(email) {
  const now = Date.now();
  let entry = inMemoryLoginFailures.get(email);
  if (!entry) {
    entry = { count: 0, firstAttempt: now, lockedUntil: 0 };
    inMemoryLoginFailures.set(email, entry);
  }
  // If within window
  if (now - entry.firstAttempt <= LOCKOUT_WINDOW_MINUTES * 60 * 1000) {
    entry.count += 1;
  } else {
    // Reset the window
    entry.count = 1;
    entry.firstAttempt = now;
  }
  // If threshold exceeded, lock account
  if (entry.count >= LOCKOUT_THRESHOLD) {
    entry.lockedUntil = now + LOCKOUT_DURATION_MINUTES * 60 * 1000;
    entry.count = 0;
    entry.firstAttempt = now;
  }
  inMemoryLoginFailures.set(email, entry);
}

/**
 * Check if a given email is currently locked out due to repeated
 * failed login attempts.  If locked, returns the number of seconds
 * remaining; otherwise returns 0.  When Redis is available, it
 * checks the existence of the lock key.  Otherwise it inspects the
 * in-memory fallback map.
 *
 * @param {string} email
 * @returns {Promise<number>} seconds remaining in lock, or 0 if not locked
 */
async function checkLoginLocked(email) {
  email = (email || '').toLowerCase();
  if (!email) return 0;
  if (redisClient) {
    try {
      const lockKey = `lock:${email}`;
      const ttl = await redisClient.ttl(lockKey);
      if (ttl > 0) return ttl;
    } catch (err) {
      console.warn('Redis error in checkLoginLocked, falling back:', err);
      return await checkLoginLockedFallback(email);
    }
    return 0;
  }
  return await checkLoginLockedFallback(email);
}

/**
 * Fallback implementation of checkLoginLocked when Redis is not
 * available.  Looks up the lock state in the in‑memory map.
 *
 * @param {string} email
 * @returns {number}
 */
async function checkLoginLockedFallback(email) {
  const entry = inMemoryLoginFailures.get(email);
  if (!entry) return 0;
  const now = Date.now();
  if (entry.lockedUntil && entry.lockedUntil > now) {
    return Math.ceil((entry.lockedUntil - now) / 1000);
  }
  return 0;
}

/**
 * Reset the login failure count and lock state for a given email.
 * Call this after a successful login to clear any accumulated
 * failures.  When Redis is available, it deletes both the failure
 * counter and lock keys.  Otherwise it removes the entry from the
 * in‑memory map.
 *
 * @param {string} email
 */
async function resetLoginFailures(email) {
  email = (email || '').toLowerCase();
  if (!email) return;
  if (redisClient) {
    try {
      await redisClient.del(`login_fail:${email}`, `lock:${email}`);
    } catch (err) {
      console.warn('Redis error in resetLoginFailures, falling back:', err);
      inMemoryLoginFailures.delete(email);
    }
    return;
  }
  inMemoryLoginFailures.delete(email);
}

// ------------------------
// Banco (MySQL)
// ------------------------
// Create a connection pool for MySQL.  The pool manages a set of
// concurrent connections and automatically handles queuing when all
// connections are in use.  See the mysql2 documentation for more
// configuration options.
const pool = mysql.createPool({
  host: MYSQL_HOST,
  port: MYSQL_PORT,
  user: MYSQL_USER,
  password: MYSQL_PASSWORD,
  database: MYSQL_DATABASE,
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0,
});

// Dummy database handle used solely to satisfy existing calls to
// run/get/all which expect a db argument.  The MySQL functions
// defined above ignore this parameter, so its value does not matter.
const db = {};

/**
 * Execute a SQL statement that does not return rows (e.g. INSERT,
 * UPDATE, DELETE).  The first parameter (db) is kept for
 * compatibility with previous calls but is ignored – the function
 * always uses the global MySQL pool.  Returns the result object
 * produced by mysql2 which contains properties like affectedRows
 * and insertId.
 * @param {*} _db unused, kept for backward compatibility
 * @param {string} sql SQL statement to execute
 * @param {Array} params Parameters for the statement
 * @returns {Promise<object>} Result object
 */
function run(_db, sql, params = []) {
  return pool.execute(sql, params).then(([result]) => result);
}

/**
 * Execute a SQL query and return the first row.  If no rows
 * are returned, resolves to undefined.  The _db parameter is
 * ignored.
 * @param {*} _db unused, kept for backward compatibility
 * @param {string} sql SQL query
 * @param {Array} params Parameters for the query
 * @returns {Promise<object|undefined>} First row or undefined
 */
function get(_db, sql, params = []) {
  return pool.execute(sql, params).then(([rows]) => rows[0]);
}

/**
 * Execute a SQL query and return all rows as an array.  The
 * _db parameter is ignored.  See mysql2 documentation for details
 * about result structure.
 * @param {*} _db unused, kept for backward compatibility
 * @param {string} sql SQL query
 * @param {Array} params Parameters for the query
 * @returns {Promise<Array>} Array of rows
 */
function all(_db, sql, params = []) {
  return pool.execute(sql, params).then(([rows]) => rows);
}

// --------------------------------------------------
// Role-based access control (RBAC)
// This middleware ensures the user has the required role before proceeding.
// It relies on getUserFromRequest to resolve the user from session or token.
function requireRole(role) {
  return async (req, res, next) => {
    try {
      const user = await getUserFromRequest(req);
      if (!user || user.role !== role) {
        return res.status(403).json({ error: 'forbidden' });
      }
      // attach user to request for downstream handlers if needed
      req.user = user;
      next();
    } catch (err) {
      console.error(err);
      res.status(500).json({ error: 'internal error' });
    }
  };
}

async function initDB() {
  // Create the users table.  In MySQL we use VARCHAR types for IDs and
  // strings, with a TIMESTAMP column for created_at.  The role
  // column defaults to 'user' and can be used to distinguish admins.
  await run(
    db,
    `CREATE TABLE IF NOT EXISTS users (
      id VARCHAR(36) PRIMARY KEY,
      email VARCHAR(255) UNIQUE NOT NULL,
      password_hash VARCHAR(255) NOT NULL,
      name VARCHAR(255),
      role VARCHAR(10) NOT NULL DEFAULT 'user',
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`
  );

  // Ensure role column exists when migrating from an older schema.  In
  // MySQL the column may already exist; attempts to add it will
  // generate an error which we swallow.  We use VARCHAR(10) here to
  // align with the table definition above.
  try {
    await run(db, "ALTER TABLE users ADD COLUMN role VARCHAR(10) NOT NULL DEFAULT 'user'");
  } catch (_err) {
    // ignore duplicate column errors
  }

  await run(db, `CREATE TABLE IF NOT EXISTS sessions (
    id VARCHAR(36) PRIMARY KEY,
    user_id VARCHAR(36) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    ip VARCHAR(255),
    user_agent TEXT,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
  // Ensure the ip and user_agent columns exist in case of migration from
  // a previous schema.  Duplicate column errors are ignored.
  try {
    await run(db, 'ALTER TABLE sessions ADD COLUMN ip VARCHAR(255)');
  } catch (_err) {
    // ignore duplicate column error
  }
  try {
    await run(db, 'ALTER TABLE sessions ADD COLUMN user_agent TEXT');
  } catch (_err) {
    // ignore duplicate column error
  }

  // Table to persist refresh tokens for fallback when Redis is
  // unavailable.  Each token is a random string mapped to a
  // user_id with an expiration timestamp.  Tokens are rotated on
  // refresh.  Note: when using Redis exclusively, this table may
  // remain empty.  We always create it to maintain compatibility.
  await run(db, `CREATE TABLE IF NOT EXISTS refresh_tokens (
    token VARCHAR(255) PRIMARY KEY,
    user_id VARCHAR(36) NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // Simple table to record high level events across the system.  Each
  // log entry captures the timestamp, the acting user (if any), the
  // originating IP address and a short description of what happened.
  await run(db, `CREATE TABLE IF NOT EXISTS system_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    user_id VARCHAR(36),
    ip VARCHAR(255),
    action TEXT NOT NULL,
    details TEXT
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // Demo orders table.  In uma aplicação real você teria itens
  // relacionados, mas para fins de relatório simples basta
  // armazenar o valor total e a referência ao usuário.  Este campo é
  // atualmente não utilizado pelo front‑end, mas torna possível
  // demonstrar métricas na rota /api/stats.
  await run(db, `CREATE TABLE IF NOT EXISTS orders (
    id VARCHAR(36) PRIMARY KEY,
    user_id VARCHAR(36) NOT NULL,
    total DECIMAL(10,2) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    status ENUM('novo','confirmado','enviado') DEFAULT 'novo',
    FOREIGN KEY(user_id) REFERENCES users(id)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);
  // In case of migration from an older schema that lacked the status column,
  // attempt to add it.  MySQL will ignore duplicate column errors.
  try {
    await run(db, "ALTER TABLE orders ADD COLUMN status ENUM('novo','confirmado','enviado') DEFAULT 'novo'");
  } catch (e) {
    // ignore duplicate column errors
  }

  // Cada pedido possui itens associados. Esta tabela armazena cada
  // produto comprado em um pedido, incluindo a quantidade e o preço
  // unitário no momento da compra.  Usamos VARCHAR para compatibilidade
  // com identificadores alfanuméricos e DECIMAL para preços.
  await run(db, `CREATE TABLE IF NOT EXISTS order_items (
    id VARCHAR(36) PRIMARY KEY,
    order_id VARCHAR(36) NOT NULL,
    product_id VARCHAR(255) NOT NULL,
    quantity INT NOT NULL,
    price DECIMAL(10,2) NOT NULL,
    FOREIGN KEY(order_id) REFERENCES orders(id) ON DELETE CASCADE
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  // seed admin em DEV se não existir
  if (!IS_PROD) {
    // Seed or update all default admin accounts.  Each admin email is ensured
    // to exist with the "admin" role.  If an account already exists but
    // lacks the admin role, it will be updated.  New accounts are created
    // with a default password defined via ADMIN_PASSWORD or using 'admin123'.
    const defaultPassword = process.env.ADMIN_PASSWORD || 'admin123';
    for (const email of ADMIN_EMAILS) {
      const existing = await get(db, 'SELECT id, role FROM users WHERE email = ?', [email]);
      if (!existing) {
        const hash = await bcrypt.hash(defaultPassword, 12);
        const id = uuidv4();
        const name = email.split('@')[0];
        await run(
          db,
          'INSERT INTO users(id, email, password_hash, name, role, created_at) VALUES (?,?,?,?,?,NOW())',
          [id, email, hash, name, 'admin']
        );
        console.log(`👤 Usuário seed criado: ${email} /`, defaultPassword);
      } else if (existing.role !== 'admin') {
        await run(db, 'UPDATE users SET role = ? WHERE id = ?', ['admin', existing.id]);
        console.log(`🔄 Atualizado papel de usuário ${email} para admin`);
      }
    }
  }
}

// ------------------------
// Middlewares
// ------------------------
app.disable('x-powered-by');
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());

// ------------------------------------------------------------------------
// CSRF Protection
//
// Implementação simples de proteção contra CSRF baseada no padrão "double
// submit cookie":
//  - O endpoint GET /api/csrf-token emite um token aleatório e o define
//    em um cookie acessível ao JavaScript (não HttpOnly). O token é
//    retornado também no corpo da resposta para que o front-end possa
//    armazená-lo.
//  - Para todos os métodos mutáveis (POST/PUT/PATCH/DELETE) sob /api, o
//    middleware a seguir valida se o token enviado no cabeçalho
//    X-CSRF-Token (ou no corpo como csrfToken) corresponde ao token
//    presente no cookie. Caso contrário, responde com 403.
const CSRF_COOKIE = process.env.CSRF_COOKIE || 'csrfToken';
function generateCsrfToken() {
  return crypto.randomBytes(32).toString('hex');
}
// Endpoint para obter um CSRF token. Deve ser chamado pelo front-end
// logo após o carregamento da página. O token é armazenado em um cookie
// com SameSite=Lax e sem atributo HttpOnly, permitindo leitura pelo
// JavaScript. Em produção o cookie também será marcado como Secure.
app.get('/api/csrf-token', (req, res) => {
  const token = generateCsrfToken();
  const cookieOpts = {
    httpOnly: false,
    sameSite: 'Lax',
    secure: IS_PROD,
    maxAge: SESSION_TTL_HOURS * 60 * 60 * 1000,
    path: '/',
  };
  res.cookie(CSRF_COOKIE, token, cookieOpts);
  res.json({ csrfToken: token });
});
// Middleware para validar token CSRF em requisições que modificam o estado.
app.use((req, res, next) => {
  const method = req.method.toUpperCase();
  // Verifica apenas rotas da API e métodos mutáveis
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) && req.path.startsWith('/api')) {
    const tokenCookie = req.cookies[CSRF_COOKIE];
    // O token pode ser enviado no header ou no corpo
    const tokenHeader = req.headers['x-csrf-token'] || req.headers['X-CSRF-Token'];
    const tokenBody = req.body && req.body.csrfToken;
    const providedToken = tokenHeader || tokenBody;
    if (!tokenCookie || !providedToken || tokenCookie !== providedToken) {
      return res.status(403).json({ error: 'CSRF token missing or invalid' });
    }
  }
  next();
});

// CORS restrito
app.use(
  cors({
    origin(origin, cb) {
      if (!origin) return cb(null, true); // permitir same-origin / ferramentas locais
      const allowed = ALLOWED_ORIGINS.includes(origin);
      cb(allowed ? null : new Error('Not allowed by CORS'), allowed);
    },
    credentials: true,
  })
);

// Headers de segurança "à la" server HTTP nativo
app.use((req, res, next) => {
  // Conteúdo só do próprio site e APIs mesmas-origens; ajuste se usar CDN
  // Define a restrictive Content Security Policy.  We deliberately
  // avoid using 'unsafe-inline' for scripts and only allow our own
  // domain plus specific CDNs used by the front‑end.  Chart.js is
  // loaded from cdn.jsdelivr.net and Google Fonts from
  // fonts.googleapis.com/fonts.gstatic.com.  Inline styles are still
  // permitted to allow simple style attributes in HTML, but scripts
  // must be loaded from approved sources.
  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      // Only allow scripts served from our origin and from jsDelivr
      // (Chart.js) and optionally other approved CDNs.  No
      // 'unsafe-inline' to prevent injection of arbitrary code.
      "script-src 'self' https://cdn.jsdelivr.net",
      // Allow styles from our origin and Google Fonts.  Inline
      // styles are allowed for backwards compatibility with existing
      // markup.  Consider removing 'unsafe-inline' and adding
      // nonces if inline styles are eliminated.
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
      // Permit images from our origin and any HTTPS location, as
      // product images may be hosted on CDNs.  Data URIs are allowed
      // for inline placeholders.
      "img-src 'self' data: https:",
      // Restrict outbound XHR/Fetch/WebSocket connections to our
      // origin only.  Adjust if the API is hosted on a separate
      // subdomain.
      "connect-src 'self'",
      // Allow fonts to be fetched from our origin and Google Fonts.
      "font-src 'self' https://fonts.gstatic.com",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join('; ')
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), camera=(), microphone=(), payment=()');
  // Enable additional protections for isolation and cross-origin interactions.
  // These headers instruct the browser to isolate the document and restrict cross-origin resource access.
  res.setHeader('Cross-Origin-Embedder-Policy', 'require-corp');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  if (IS_PROD && req.secure) {
    res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  }
  next();
});

// Rate limit (global) — 300 req / 15 min por IP
// If express-rate-limit is available use it, otherwise no-op to avoid runtime errors.
let globalLimiter;
if (rateLimit) {
  globalLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 300,
    standardHeaders: true,
    legacyHeaders: false,
  });
} else {
  // Fallback: simple pass-through middleware when express-rate-limit is not installed.
  globalLimiter = (_req, _res, next) => next();
}
app.use(globalLimiter);

// ------------------------
// Utilidades de sessão
// ------------------------
function addHours(date, hours) {
  return new Date(date.getTime() + hours * 3600 * 1000);
}

// ------------------------
// Simple token utilities (JWT-like)
// ------------------------
function base64urlEncode(str) {
  return Buffer.from(str).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function base64urlDecode(str) {
  // pad string with '=' to length multiple of 4
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  const pad = str.length % 4;
  if (pad) str += '='.repeat(4 - pad);
  return Buffer.from(str, 'base64').toString();
}
function createToken(payload) {
  // payload: object with fields {id, email, role, exp}
  const header = { alg: 'HS256', typ: 'JWT' };
  const headerEncoded = base64urlEncode(JSON.stringify(header));
  const payloadEncoded = base64urlEncode(JSON.stringify(payload));
  const signature = crypto.createHmac('sha256', TOKEN_SECRET).update(`${headerEncoded}.${payloadEncoded}`).digest('base64');
  const signatureEncoded = signature.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return `${headerEncoded}.${payloadEncoded}.${signatureEncoded}`;
}
function verifyToken(token) {
  try {
    const [headerEncoded, payloadEncoded, signature] = token.split('.');
    if (!headerEncoded || !payloadEncoded || !signature) return null;
    const expectedSig = crypto.createHmac('sha256', TOKEN_SECRET).update(`${headerEncoded}.${payloadEncoded}`).digest('base64');
    const expectedSigEncoded = expectedSig.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    if (expectedSigEncoded !== signature) return null;
    const payloadJson = base64urlDecode(payloadEncoded);
    const payload = JSON.parse(payloadJson);
    // check exp
    if (payload.exp && Date.now() > payload.exp) return null;
    return payload;
  } catch (_) {
    return null;
  }
}

// Helper: get user information from token or session cookie
async function getUserFromRequest(req) {
  // Check Authorization header for Bearer token
  const authHeader = req.headers?.authorization || '';
  if (authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice(7);
    const payload = verifyToken(token);
    if (payload && payload.id) {
      // Build session-like object
      return { id: payload.id, email: payload.email, name: payload.name || null, role: payload.role };
    }
  }
  // Fallback to session cookie
  const tokenCookie = req.cookies?.[SESSION_COOKIE];
  const session = await getSession(tokenCookie);
  if (!session) return null;
  // When reading the session, rely on the stored role from the users
  // table.  Do not deduce admin status based solely on email.  The
  // init logic promotes e‑mails in ADMIN_EMAILS to role 'admin'.
  return {
    id: session.user_id,
    email: session.email,
    name: session.name,
    role: session.role || 'user',
  };
}

async function createSession(userId, ip = null, userAgent = null) {
  const id = uuidv4();
  const now = new Date();
  const exp = addHours(now, SESSION_TTL_HOURS);
  // When Redis is available, store the session in Redis with a TTL.  We
  // include ip and user_agent for audit/logging.  The DB is still
  // updated for history and fallback.
  let redisStored = false;
  if (redisClient) {
    try {
      const ttlSeconds = Math.floor(SESSION_TTL_HOURS * 3600);
      const sessionData = JSON.stringify({
        user_id: userId,
        created_at: now.toISOString(),
        expires_at: exp.toISOString(),
        ip,
        user_agent: userAgent,
      });
      await redisClient.setEx(`sess:${id}`, ttlSeconds, sessionData);
      redisStored = true;
    } catch (err) {
      console.warn('Redis setEx failed, falling back to DB session:', err);
      // fall through to DB storage
    }
  }
  // Always persist the session in MySQL for history and fallback.  If the
  // row already exists (should not happen), it will be updated.  We
  // include ip and user_agent if provided.
  try {
    await run(db, 'INSERT INTO sessions(id, user_id, created_at, expires_at, ip, user_agent) VALUES (?,?,?,?,?,?)', [
      id,
      userId,
      now.toISOString(),
      exp.toISOString(),
      ip,
      userAgent,
    ]);
  } catch (err) {
    console.warn('DB insert session failed:', err);
  }
  return { id, exp };
}

async function getSession(token) {
  if (!token) return null;
  // If Redis is available, attempt to fetch session data from Redis.
  if (redisClient) {
    try {
      const json = await redisClient.get(`sess:${token}`);
      if (json) {
        const sess = JSON.parse(json);
        // Check expiration explicitly: Redis TTL will expire keys, but we verify to be safe.
        if (sess.expires_at && new Date(sess.expires_at) < new Date()) {
          await redisClient.del(`sess:${token}`);
          return null;
        }
        // Retrieve user details from the database.  We cannot store
        // personal data in Redis for compliance reasons; instead we
        // store only the user_id in Redis and join against the users
        // table on each request.
        const user = await get(db, 'SELECT id, email, name, role FROM users WHERE id = ?', [sess.user_id]);
        if (!user) return null;
        return {
          id: token,
          user_id: sess.user_id,
          created_at: sess.created_at,
          expires_at: sess.expires_at,
          ip: sess.ip || null,
          user_agent: sess.user_agent || null,
          email: user.email,
          name: user.name,
          role: user.role,
        };
      }
      // If not found in Redis, fall through to DB lookup (session may
      // have been created before Redis was configured)
    } catch (err) {
      console.warn('Redis get failed, falling back to DB session:', err);
      // fall through to DB
    }
  }
  // Fallback: fetch session from MySQL.  This branch also handles
  // sessions created before Redis integration or when Redis is
  // unavailable.
  const row = await get(db, 'SELECT s.*, u.email, u.name, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?', [token]);
  if (!row) return null;
  if (new Date(row.expires_at) < new Date()) {
    await run(db, 'DELETE FROM sessions WHERE id = ?', [token]);
    return null;
  }
  return row;
}

async function destroySession(token) {
  // Remove session from Redis if available.  If an error occurs, we
  // simply log it and fall back to database deletion.
  if (redisClient) {
    try {
      await redisClient.del(`sess:${token}`);
    } catch (err) {
      console.warn('Redis del failed, continuing to delete from DB:', err);
    }
  }
  await run(db, 'DELETE FROM sessions WHERE id = ?', [token]);
}

// ----------------------------------------------------------------------
// Refresh token utilities
//
// Refresh tokens are opaque random strings stored in Redis (or the
// database as a fallback).  They map to a user and expire after a
// configurable TTL (REFRESH_TOKEN_TTL_DAYS).  On successful login
// or token refresh, a new refresh token is issued and the old one is
// revoked.

/**
 * Generate a new refresh token for a user.  The token is stored
 * either in Redis with a TTL or in the MySQL refresh_tokens table.
 *
 * @param {string} userId The ID of the user to associate with the token
 * @returns {Promise<{token: string, exp: Date}>} The token and its expiration date
 */
async function createRefreshToken(userId) {
  const token = uuidv4();
  const now = new Date();
  const exp = new Date(now.getTime() + REFRESH_TOKEN_TTL_DAYS * 24 * 3600 * 1000);
  // Store in Redis if available.  Use setEx for TTL.
  if (redisClient) {
    try {
      const payload = JSON.stringify({ user_id: userId, expires_at: exp.toISOString() });
      await redisClient.setEx(`refresh:${token}`, REFRESH_TOKEN_TTL_DAYS * 24 * 3600, payload);
      return { token, exp };
    } catch (err) {
      console.warn('Redis setEx refresh failed, falling back to DB:', err);
      // fall through to DB
    }
  }
  // Fallback: insert into DB
  await run(db, 'INSERT INTO refresh_tokens(token, user_id, expires_at) VALUES (?,?,?)', [token, userId, exp.toISOString()]);
  return { token, exp };
}

/**
 * Retrieve a refresh token and verify its expiration.  If the token
 * exists and is valid, returns the associated user ID.  If the token
 * has expired or does not exist, null is returned.
 *
 * @param {string} token The refresh token string
 * @returns {Promise<{userId: string, expiresAt: Date} | null>}
 */
async function getRefreshToken(token) {
  if (!token) return null;
  // Try Redis first
  if (redisClient) {
    try {
      const json = await redisClient.get(`refresh:${token}`);
      if (json) {
        const data = JSON.parse(json);
        const expiresAt = new Date(data.expires_at);
        if (expiresAt < new Date()) {
          await redisClient.del(`refresh:${token}`);
          return null;
        }
        return { userId: data.user_id, expiresAt };
      }
    } catch (err) {
      console.warn('Redis get refresh failed, falling back to DB:', err);
      // fall through
    }
  }
  // Fallback: look up in DB
  const row = await get(db, 'SELECT user_id, expires_at FROM refresh_tokens WHERE token = ?', [token]);
  if (!row) return null;
  const expiresAt = new Date(row.expires_at);
  if (expiresAt < new Date()) {
    // Remove expired token
    await run(db, 'DELETE FROM refresh_tokens WHERE token = ?', [token]);
    return null;
  }
  return { userId: row.user_id, expiresAt };
}

/**
 * Delete a refresh token from storage.  Used when revoking or
 * rotating tokens.  Always attempt Redis deletion, then fall back to
 * the DB.  Errors are logged but not thrown.
 *
 * @param {string} token
 */
async function deleteRefreshToken(token) {
  if (!token) return;
  if (redisClient) {
    try {
      await redisClient.del(`refresh:${token}`);
    } catch (err) {
      console.warn('Redis del refresh failed, continuing:', err);
    }
  }
  try {
    await run(db, 'DELETE FROM refresh_tokens WHERE token = ?', [token]);
  } catch (err) {
    // ignore errors on DB deletion
  }
}

function setSessionCookie(res, token, exp) {
  res.cookie(SESSION_COOKIE, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: IS_PROD, // em produção, servir via HTTPS
    expires: exp,
    path: '/',
  });
}

// ------------------------
// E-mail (SMTP)
// ------------------------
function makeTransport() {
  if (!SMTP_HOST || !SMTP_USER || !SMTP_PASS) {
    console.warn('✉️ SMTP não configurado (defina SMTP_HOST, SMTP_USER, SMTP_PASS). /api/contact funcionará em modo dev (log).');
    return null;
  }
  return nodemailer.createTransport({
    host: SMTP_HOST,
    port: SMTP_PORT,
    secure: SMTP_SECURE,
    auth: { user: SMTP_USER, pass: SMTP_PASS },
  });
}

const mailer = makeTransport();

async function sendEmail({ to, subject, text, html }) {
  if (!mailer) {
    console.log('📨 [DEV] E-mail simulado:', { to, subject, text, html });
    return { simulated: true };
  }
  return mailer.sendMail({ from: MAIL_FROM, to, subject, text, html });
}

// ----------------------------------------------------------------------
// Logging utility
//
// The logEvent function inserts a row into the system_logs table.  It
// accepts an object with the fields userId, ip, action and optional
// details.  If something goes wrong during logging we intentionally
// swallow the exception so that the original request is not affected.
async function logEvent({ userId = null, ip = null, action, details = null }) {
  try {
    const now = new Date().toISOString();
    await run(db, 'INSERT INTO system_logs(created_at,user_id,ip,action,details) VALUES (?,?,?,?,?)', [
      now,
      userId,
      ip,
      action,
      details,
    ]);
  } catch (_) {
    // Falha silenciosa: o log não pode impedir a operação principal
  }
}

// ------------------------
// Rotas
// ------------------------

// healthcheck
app.get('/health', (req, res) => {
  res.json({ status: 'ok', env: NODE_ENV });
});

// Auth: Register (dev-only)
app.post('/api/auth/register', async (req, res) => {
  if (IS_PROD) return res.status(403).json({ error: 'register disabled in production' });
  const { email, password, name } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'email and password required' });
  // Valida e‑mail permitindo domínios sem ponto. Alguns endereços de
  // desenvolvimento podem não incluir um subdomínio (por exemplo
  // "admin@local"). A expressão regular abaixo torna o ponto
  // opcional após o domínio, aceitando tanto "user@exemplo.com" quanto
  // "user@local".  Ainda assim evita espaços e múltiplos "@".
  if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+(\.[^\s@]+)?$/.test(email)) {
    return res.status(400).json({ error: 'invalid email' });
  }
  if (typeof password !== 'string') {
    return res.status(400).json({ error: 'invalid password' });
  }
  // Enforce strong password: at least 8 chars with lowercase, uppercase and number
  const strong = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}$/.test(password);
  if (!strong) {
    return res.status(400).json({ error: 'weak password' });
  }
  try {
    const exists = await get(db, 'SELECT id FROM users WHERE email = ?', [email]);
    if (exists) return res.status(409).json({ error: 'user already exists' });
    const hash = await bcrypt.hash(password, 12);
    const id = uuidv4();
    await run(db, 'INSERT INTO users(id,email,password_hash,name,created_at) VALUES (?,?,?,?,NOW())', [
      id,
      email,
      hash,
      name || null,
    ]);
    // registra criação de usuário
    await logEvent({ userId: id, ip: req.ip, action: 'user_registered', details: `email=${email}` });
    res.status(201).json({ id, email });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'internal error' });
  }
});

// Rate limit específico para login — 5 tentativas por IP/15min.
// Se express-rate-limit não estiver disponível, utilizamos um fallback em memória.
let loginLimiter;
if (rateLimit) {
  loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'too many login attempts, try again later' },
    // Combina IP normalizado + e-mail para reduzir o impacto de IPs
    // compartilhados e evitar contornar o limite com variantes IPv6. O helper
    // ipKeyGenerator, quando disponível, lida com IPv6 de forma segura.
    keyGenerator: (req, res) => {
      const ip = ipKeyGenerator(req, res);
      const email = (req.body && req.body.email) || '';
      return `${ip}:${email}`;
    },
  });
} else {
  // Fallback: simple in-memory tracking of attempts per (IP,email)
  const attempts = new Map();
  const LOGIN_WINDOW = 15 * 60 * 1000; // 15 minutes
  const LOGIN_MAX = 5;
  // Periodically clear old entries to avoid unbounded growth
  setInterval(() => {
    const now = Date.now();
    for (const [key, entry] of attempts.entries()) {
      if (now - entry.firstAttempt > LOGIN_WINDOW) {
        attempts.delete(key);
      }
    }
  }, LOGIN_WINDOW);
  loginLimiter = (req, res, next) => {
    const email = (req.body && req.body.email) || '';
    const key = `${req.ip}:${email}`;
    const now = Date.now();
    let entry = attempts.get(key);
    if (!entry) {
      entry = { count: 0, firstAttempt: now };
      attempts.set(key, entry);
    }
    // Reset window if time expired
    if (now - entry.firstAttempt > LOGIN_WINDOW) {
      entry.count = 0;
      entry.firstAttempt = now;
    }
    entry.count += 1;
    if (entry.count > LOGIN_MAX) {
      return res.status(429).json({ error: 'too many login attempts, try again later' });
    }
    next();
  };
}

app.post('/api/auth/login', loginLimiter, async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'email and password required' });
  // Valida e‑mail permitindo domínios sem ponto (por exemplo "admin@local").
  // A expressão regular torna o ponto opcional após o domínio, mantendo
  // verificação de ausência de espaços e caracteres inválidos.
  if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+(\.[^\s@]+)?$/.test(email)) {
    return res.status(400).json({ error: 'invalid email' });
  }
  if (typeof password !== 'string') {
    return res.status(400).json({ error: 'invalid password' });
  }
  // Check if this account is currently locked due to too many failed attempts.
  try {
    const lockTtl = await checkLoginLocked(email);
    if (lockTtl > 0) {
      // Do not reveal the exact remaining time to the attacker; provide a generic message.
      return res.status(429).json({ error: 'too many failed attempts, please try again later' });
    }
  } catch (err) {
    console.warn('Error checking login lock status:', err);
    // Fail open: continue to authenticate even if lock check fails.
  }
  try {
    const user = await get(db, 'SELECT * FROM users WHERE email = ?', [email]);
    if (!user) {
      // Não revelou se o usuário existe; regista tentativa de login falha
      await logEvent({ ip: req.ip, action: 'login_failed', details: `unknown email ${email}` });
      // Record the failure for brute‑force protection
      await recordLoginFailure(email);
      return res.status(401).json({ error: 'invalid credentials' });
    }
    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) {
      await logEvent({ userId: user.id, ip: req.ip, action: 'login_failed', details: `wrong password for ${email}` });
      // Record the failure for brute‑force protection
      await recordLoginFailure(email);
      return res.status(401).json({ error: 'invalid credentials' });
    }
    // On successful login, clear any recorded failures/locks
    try {
      await resetLoginFailures(email);
    } catch (err) {
      console.warn('Error clearing login failures:', err);
    }

    // Create a new session, capturing IP and user‑agent for audit
    const { id: sessionId, exp } = await createSession(user.id, req.ip, req.get('user-agent'));
    setSessionCookie(res, sessionId, exp);
    // Determine the role from database.  Ensure that users in
    // ADMIN_EMAILS always have the admin role.  If a matching email is
    // discovered and the user is not yet an admin, we upgrade their role
    // in the database.  Otherwise we fall back to the stored role or
    // default "user".
    let role = user.role || 'user';
    if (ADMIN_EMAILS.includes(user.email) && role !== 'admin') {
      try {
        await run(db, 'UPDATE users SET role = ? WHERE id = ?', ['admin', user.id]);
        role = 'admin';
      } catch (err) {
        // If update fails, log error but continue with existing role
        console.error('Failed to upgrade user role:', err);
      }
    }
    // Create JWT-like token (expires in SESSION_TTL_HOURS).  The token
    // includes the role for potential stateless use, though the front
    // end does not rely on this token.
    const payload = {
      id: user.id,
      email: user.email,
      name: user.name,
      role,
      exp: Date.now() + ACCESS_TOKEN_TTL_MINUTES * 60 * 1000,
    };
    const token = createToken(payload);
    // Set a non-HttpOnly token cookie to enable optional JWT use on the
    // client.  While our front-end does not depend on this, keeping
    // parity with previous behavior simplifies backwards compatibility.
    res.cookie('token', token, {
      httpOnly: false,
      sameSite: 'lax',
      secure: IS_PROD,
      // Use access token expiration, not session expiration, for this cookie
      expires: new Date(payload.exp),
      path: '/',
    });
    // Create and set a refresh token cookie (HttpOnly) to allow
    // clients to obtain new access tokens without re-authentication.
    try {
      const { token: refreshToken, exp: refreshExp } = await createRefreshToken(user.id);
      res.cookie(REFRESH_TOKEN_COOKIE, refreshToken, {
        httpOnly: true,
        sameSite: 'lax',
        secure: IS_PROD,
        expires: refreshExp,
        path: '/',
      });
    } catch (err) {
      console.warn('Failed to create refresh token:', err);
    }
    // Log login success
    await logEvent({ userId: user.id, ip: req.ip, action: 'login_success', details: null });
    res.json({ id: user.id, email: user.email, name: user.name, role, token });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'internal error' });
  }
});

app.post('/api/auth/logout', async (req, res) => {
  const token = req.cookies?.[SESSION_COOKIE];
  if (token) await destroySession(token);
  // Clear session cookie and refresh token cookie on logout.  Also
  // remove the refresh token from storage so that it cannot be used
  // again.  Note: we ignore errors during deletion.
  res.clearCookie(SESSION_COOKIE, { path: '/' });
  const refreshToken = req.cookies?.[REFRESH_TOKEN_COOKIE];
  if (refreshToken) {
    try {
      await deleteRefreshToken(refreshToken);
    } catch (_) {
      // ignore errors on deletion
    }
    res.clearCookie(REFRESH_TOKEN_COOKIE, { path: '/' });
  }
  res.json({ ok: true });
});

// ----------------------------------------------------------------------
// Refresh access token
//
// Clients can call this endpoint to obtain a new short‑lived access
// token using a long‑lived refresh token stored in an HttpOnly
// cookie.  The old refresh token is revoked and replaced with a
// new one.  If the refresh token is missing, invalid or expired,
// a 401 Unauthorized response is returned.
app.post('/api/auth/refresh', async (req, res) => {
  try {
    // Retrieve the refresh token from the cookie first, falling back
    // to the request body for clients that cannot use cookies.
    const oldToken = req.cookies?.[REFRESH_TOKEN_COOKIE] || (req.body && req.body.refreshToken);
    if (!oldToken) {
      return res.status(401).json({ error: 'invalid refresh token' });
    }
    const data = await getRefreshToken(oldToken);
    if (!data) {
      return res.status(401).json({ error: 'invalid refresh token' });
    }
    const user = await get(db, 'SELECT id, email, name, role FROM users WHERE id = ?', [data.userId]);
    if (!user) {
      // Remove invalid token
      await deleteRefreshToken(oldToken);
      return res.status(401).json({ error: 'invalid refresh token' });
    }
    // Issue a new refresh token and revoke the old one
    const { token: newRefresh, exp: newRefreshExp } = await createRefreshToken(user.id);
    await deleteRefreshToken(oldToken);
    // Create a new access token with short TTL
    const accessPayload = {
      id: user.id,
      email: user.email,
      name: user.name,
      role: user.role,
      exp: Date.now() + ACCESS_TOKEN_TTL_MINUTES * 60 * 1000,
    };
    const newAccess = createToken(accessPayload);
    // Set cookies
    res.cookie(REFRESH_TOKEN_COOKIE, newRefresh, {
      httpOnly: true,
      sameSite: 'lax',
      secure: IS_PROD,
      expires: newRefreshExp,
      path: '/',
    });
    res.cookie('token', newAccess, {
      httpOnly: false,
      sameSite: 'lax',
      secure: IS_PROD,
      expires: new Date(accessPayload.exp),
      path: '/',
    });
    return res.json({ token: newAccess });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'internal error' });
  }
});

app.get('/api/auth/me', async (req, res) => {
  try {
    const user = await getUserFromRequest(req);
    if (!user) return res.status(401).json({ error: 'unauthorized' });
    res.json({
      authenticated: true,
      id: user.id,
      email: user.email,
      name: user.name,
      role: user.role
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'internal error' });
  }
});

// Atualizar dados do perfil (nome e e‑mail).  Requer usuário autenticado.
app.post('/api/auth/update-profile', async (req, res) => {
  try {
    const user = await getUserFromRequest(req);
    if (!user) return res.status(401).json({ error: 'unauthorized' });
    const { name, email } = req.body || {};
    if (!name && !email) return res.status(400).json({ error: 'nothing to update' });
    // Se email for atualizado, verifica duplicidade
    if (email) {
      const existing = await get(db, 'SELECT id FROM users WHERE email = ? AND id != ?', [email, user.id]);
      if (existing) return res.status(409).json({ error: 'email already in use' });
    }
    const updates = [];
    const params = [];
    if (name) {
      updates.push('name = ?');
      params.push(name);
    }
    if (email) {
      updates.push('email = ?');
      params.push(email);
    }
    params.push(user.id);
    await run(db, `UPDATE users SET ${updates.join(', ')} WHERE id = ?`, params);
    await logEvent({ userId: user.id, ip: req.ip, action: 'profile_updated', details: `updated fields: ${updates.join(', ')}` });
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'internal error' });
  }
});

// Alterar senha. Requer usuário autenticado e senha atual correta.
app.post('/api/auth/change-password', async (req, res) => {
  try {
    const user = await getUserFromRequest(req);
    if (!user) return res.status(401).json({ error: 'unauthorized' });
    const { currentPassword, newPassword } = req.body || {};
    if (!currentPassword || !newPassword) return res.status(400).json({ error: 'currentPassword and newPassword required' });
    const row = await get(db, 'SELECT password_hash FROM users WHERE id = ?', [user.id]);
    if (!row) return res.status(400).json({ error: 'invalid user' });
    const ok = await bcrypt.compare(currentPassword, row.password_hash);
    if (!ok) return res.status(401).json({ error: 'invalid current password' });
    // Enforce strong password
    const strong = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}$/.test(newPassword);
    if (!strong) return res.status(400).json({ error: 'weak password' });
    const hash = await bcrypt.hash(newPassword, 12);
    await run(db, 'UPDATE users SET password_hash = ? WHERE id = ?', [hash, user.id]);
    await logEvent({ userId: user.id, ip: req.ip, action: 'password_changed', details: null });
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'internal error' });
  }
});

// Listar pedidos do usuário autenticado
app.get('/api/orders', async (req, res) => {
  try {
    const user = await getUserFromRequest(req);
    if (!user) return res.status(401).json({ error: 'unauthorized' });
    const orders = await all(db, 'SELECT id, total, created_at FROM orders WHERE user_id = ? ORDER BY created_at DESC', [user.id]);
    res.json(orders);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'internal error' });
  }
});

// ----------------------------------------------------------------------
// User sessions API
//
// Allows authenticated users to view and manage their active sessions.
// GET /api/auth/sessions returns a list of sessions for the current user.
// DELETE /api/auth/sessions/:sessionId revokes a specific session.  If
// the user revokes their own current session, the session and
// refresh cookies are cleared.

/**
 * Retrieve all active sessions for a user.  Expired sessions are
 * ignored.  Results are ordered by creation date descending.
 * @param {string} userId
 * @returns {Promise<Array>} List of session objects {id, created_at, expires_at, ip, user_agent}
 */
async function getUserSessions(userId) {
  const nowIso = new Date().toISOString();
  const rows = await all(
    db,
    'SELECT id, user_id, created_at, expires_at, ip, user_agent FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC',
    [userId, nowIso]
  );
  return rows || [];
}

app.get('/api/auth/sessions', async (req, res) => {
  try {
    const user = await getUserFromRequest(req);
    if (!user) return res.status(401).json({ error: 'unauthorized' });
    const sessions = await getUserSessions(user.id);
    const currentToken = req.cookies?.[SESSION_COOKIE] || null;
    const result = sessions.map((s) => ({
      id: s.id,
      created_at: s.created_at,
      expires_at: s.expires_at,
      ip: s.ip,
      user_agent: s.user_agent,
      is_current: currentToken === s.id,
    }));
    res.json(result);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'internal error' });
  }
});

app.delete('/api/auth/sessions/:sessionId', async (req, res) => {
  try {
    const user = await getUserFromRequest(req);
    if (!user) return res.status(401).json({ error: 'unauthorized' });
    const { sessionId } = req.params;
    // Validate that the session belongs to the current user and is active
    const sessionRow = await get(db, 'SELECT user_id FROM sessions WHERE id = ?', [sessionId]);
    if (!sessionRow || sessionRow.user_id !== user.id) {
      return res.status(404).json({ error: 'session not found' });
    }
    // Destroy the session (both Redis and DB)
    await destroySession(sessionId);
    // If the user revoked their own current session, clear cookies
    const currentToken = req.cookies?.[SESSION_COOKIE] || null;
    if (currentToken && currentToken === sessionId) {
      res.clearCookie(SESSION_COOKIE, { path: '/' });
      const refreshToken = req.cookies?.[REFRESH_TOKEN_COOKIE];
      if (refreshToken) {
        try {
          await deleteRefreshToken(refreshToken);
        } catch (_) {
          // ignore
        }
        res.clearCookie(REFRESH_TOKEN_COOKIE, { path: '/' });
      }
    }
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'internal error' });
  }
});

// ----------------------------------------------------------------------
// ADMIN ORDERS API
//
// As rotas abaixo fornecem funcionalidades para que o administrador
// gerencie pedidos realizados pelos usuários. Somente usuários com
// papel 'admin' (verificado via requireRole) podem acessar estas
// rotas. Os administradores podem listar pedidos com filtros de data
// e status, obter detalhes de um pedido específico e atualizar seu
// status.

// GET /api/admin/orders
// Retorna a lista de pedidos. Parâmetros opcionais:
//  - start: data inicial (YYYY-MM-DD) — inclui pedidos a partir desta data
//  - end: data final (YYYY-MM-DD) — inclui pedidos até esta data
//  - status: filtra pedidos pelo status exato (novo, confirmado, enviado)
// Retorna um array com {id, user_id, email, total, created_at, status, items_count}.
app.get('/api/admin/orders', requireRole('admin'), async (req, res) => {
  try {
    const { start, end, status } = req.query || {};
    // Constrói cláusulas condicionais dinamicamente
    let whereClauses = [];
    let params = [];
    if (start) {
      // Filtra pedidos criados em ou após a data start
      whereClauses.push('date(o.created_at) >= date(?)');
      params.push(start);
    }
    if (end) {
      // Filtra pedidos criados em ou antes da data end
      whereClauses.push('date(o.created_at) <= date(?)');
      params.push(end);
    }
    if (status) {
      // Filtra status exato; aceita apenas valores válidos
      const valid = ['novo', 'confirmado', 'enviado'];
      if (!valid.includes(status)) {
        return res.status(400).json({ error: 'invalid status filter' });
      }
      whereClauses.push('o.status = ?');
      params.push(status);
    }
    const whereSql = whereClauses.length ? 'WHERE ' + whereClauses.join(' AND ') : '';
    // Monta consulta SQL juntando usuários e contando itens por pedido
    const sql = `
      SELECT
        o.id AS id,
        o.user_id AS user_id,
        u.email AS email,
        o.total AS total,
        o.created_at AS created_at,
        o.status AS status,
        (
          SELECT COUNT(*)
          FROM order_items oi
          WHERE oi.order_id = o.id
        ) AS items_count
      FROM orders o
      JOIN users u ON u.id = o.user_id
      ${whereSql}
      ORDER BY o.created_at DESC
    `;
    const orders = await all(db, sql, params);
    res.json(orders);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'internal error' });
  }
});

// GET /api/admin/orders/:id
// Retorna detalhes completos de um pedido, incluindo itens com nome do
// produto. Se o pedido não for encontrado, retorna 404.
app.get('/api/admin/orders/:id', requireRole('admin'), async (req, res) => {
  try {
    const orderId = req.params.id;
    // Busca o pedido e informações do usuário
    const orderRow = await get(db, 'SELECT o.*, u.email FROM orders o JOIN users u ON u.id = o.user_id WHERE o.id = ?', [orderId]);
    if (!orderRow) {
      return res.status(404).json({ error: 'order not found' });
    }
    // Carrega itens do pedido
    const items = await all(db, 'SELECT product_id, quantity, price FROM order_items WHERE order_id = ?', [orderId]);
    // Carrega produtos para mapear nome pelo id
    let products = [];
    try {
      const raw = fs.readFileSync(PRODUCTS_FILE, 'utf8');
      const parsed = JSON.parse(raw);
      products = Array.isArray(parsed) ? parsed : [];
    } catch (err) {
      products = [];
    }
    const productMap = new Map();
    for (const p of products) {
      productMap.set(String(p.id), p.name);
    }
    const detailedItems = items.map((it) => {
      return {
        product_id: it.product_id,
        name: productMap.get(String(it.product_id)) || '',
        quantity: it.quantity,
        price: it.price
      };
    });
    res.json({
      id: orderRow.id,
      user_id: orderRow.user_id,
      email: orderRow.email,
      total: orderRow.total,
      created_at: orderRow.created_at,
      status: orderRow.status,
      items: detailedItems
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'internal error' });
  }
});

// PUT /api/admin/orders/:id/status
// Atualiza o status de um pedido. Requer admin. Espera corpo JSON
// com { status: 'novo'|'confirmado'|'enviado' }.
app.put('/api/admin/orders/:id/status', requireRole('admin'), async (req, res) => {
  try {
    const orderId = req.params.id;
    const { status } = req.body || {};
    const valid = ['novo', 'confirmado', 'enviado'];
    if (!status || typeof status !== 'string' || !valid.includes(status)) {
      return res.status(400).json({ error: 'invalid status' });
    }
    // Atualiza status se pedido existir
    const result = await run(db, 'UPDATE orders SET status = ? WHERE id = ?', [status, orderId]);
    // In MySQL the result object contains affectedRows.  If zero rows
    // were updated, the order does not exist.
    if (!result || result.affectedRows === 0) {
      return res.status(404).json({ error: 'order not found' });
    }
    // Loga a mudança de status
    await logEvent({ userId: req.user?.id || null, ip: req.ip, action: 'order_status_updated', details: JSON.stringify({ orderId, status }) });
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'internal error' });
  }
});

// Criar novo pedido e registrar itens; exige autenticação
app.post('/api/orders', async (req, res) => {
  try {
    const user = await getUserFromRequest(req);
    if (!user) return res.status(401).json({ error: 'unauthorized' });
    const items = req.body && Array.isArray(req.body.items) ? req.body.items : null;
    if (!items || items.length === 0) {
      return res.status(400).json({ error: 'items required' });
    }
    // Carrega produtos do arquivo
    let products;
    try {
      const raw = fs.readFileSync(PRODUCTS_FILE, 'utf8');
      products = JSON.parse(raw);
      if (!Array.isArray(products)) products = [];
    } catch (err) {
      products = [];
    }
    let total = 0;
    const orderItems = [];
    for (const item of items) {
      const pid = String(item.id);
      const qty = parseInt(item.quantity, 10);
      if (!pid || isNaN(qty) || qty <= 0) {
        return res.status(400).json({ error: 'invalid item' });
      }
      const prodIndex = products.findIndex((p) => String(p.id) === pid);
      if (prodIndex === -1) {
        return res.status(400).json({ error: `product ${pid} not found` });
      }
      const prod = products[prodIndex];
      if (typeof prod.stock === 'number' && prod.stock < qty) {
        return res.status(400).json({ error: `produto \"${prod.name}\" sem estoque suficiente` });
      }
      total += (prod.price || 0) * qty;
      orderItems.push({ product_id: pid, quantity: qty, price: prod.price || 0 });
      if (typeof prod.stock === 'number') {
        products[prodIndex].stock = prod.stock - qty;
      }
    }
    // Atualiza arquivo de produtos com novo estoque
    try {
      fs.writeFileSync(PRODUCTS_FILE, JSON.stringify(products, null, 2));
      // Atualiza o cache em memória utilizado por /api/products
      PRODUCTS_CACHE = products;
      PRODUCTS_MTIME = Date.now();
    } catch (err) {
      console.error('Erro ao gravar products.json', err);
    }
    const orderId = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    await run(db, 'INSERT INTO orders (id, user_id, total, created_at) VALUES (?, ?, ?, ?)', [orderId, user.id, total, createdAt]);
    for (const oi of orderItems) {
      const oiId = crypto.randomUUID();
      await run(db, 'INSERT INTO order_items (id, order_id, product_id, quantity, price) VALUES (?, ?, ?, ?, ?)', [oiId, orderId, oi.product_id, oi.quantity, oi.price]);
    }
    await run(db, 'INSERT INTO system_logs (user_id, ip, action, details) VALUES (?, ?, ?, ?)', [user.id, req.ip || '', 'order_created', JSON.stringify({ orderId, total })]);
    res.status(201).json({ id: orderId, total });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'internal error' });
  }
});

// Estatísticas gerais — exige admin. Retorna quantidades de usuários, pedidos, logs e produtos.
app.get('/api/stats', requireRole('admin'), async (req, res) => {
  try {
    const usersCountRow = await get(db, 'SELECT COUNT(*) as count FROM users', []);
    const ordersCountRow = await get(db, 'SELECT COUNT(*) as count FROM orders', []);
    const logsCountRow = await get(db, 'SELECT COUNT(*) as count FROM system_logs', []);
    // Count products in products.json
    let productsCount = 0;
    try {
      const data = JSON.parse(fs.readFileSync(PRODUCTS_FILE, 'utf8'));
      productsCount = Array.isArray(data) ? data.length : 0;
    } catch (_) {
      productsCount = 0;
    }
    res.json({
      users: usersCountRow.count,
      orders: ordersCountRow.count,
      logs: logsCountRow.count,
      products: productsCount,
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'internal error' });
  }
});

// Últimos logs do sistema — exige admin. Query param limit define quantos registros retornar.
app.get('/api/system-logs', requireRole('admin'), async (req, res) => {
  try {
    const limit = Math.min(parseInt(req.query.limit, 10) || 20, 100);
    const logs = await all(
      db,
      // MySQL does not support the SQLite datetime() wrapper.  Since
      // created_at is stored as a TIMESTAMP, we can order directly by
      // the column in descending order.
      'SELECT l.*, u.email AS user_email FROM system_logs l LEFT JOIN users u ON u.id = l.user_id ORDER BY l.created_at DESC LIMIT ?',
      [limit]
    );
    res.json(logs);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'internal error' });
  }
});

// Endpoint de métricas básicas (somente administradores)
// Calcula estatísticas de latência das requisições (média, percentil 95 e 99) e total de requisições.
app.get('/api/metrics', requireRole('admin'), (req, res) => {
  const durations = metrics.durations.slice().sort((a, b) => a - b);
  const n = durations.length;
  const averageMs = n ? durations.reduce((sum, d) => sum + d, 0) / n : 0;
  const p95Ms = n ? durations[Math.floor(n * 0.95)] : 0;
  const p99Ms = n ? durations[Math.floor(n * 0.99)] : 0;
  res.json({ total: metrics.totalRequests, averageMs, p95Ms, p99Ms });
});

// Produtos
// Produtos com cache simples em memória + leitura reativa do arquivo
let PRODUCTS_CACHE = null;
let PRODUCTS_MTIME = 0;
const PRODUCTS_FILE = path.join(__dirname, 'products.json');

function loadProductsSync() {
  if (!fs.existsSync(PRODUCTS_FILE)) return [];
  const stat = fs.statSync(PRODUCTS_FILE);
  if (!PRODUCTS_CACHE || stat.mtimeMs !== PRODUCTS_MTIME) {
    PRODUCTS_CACHE = JSON.parse(fs.readFileSync(PRODUCTS_FILE, 'utf8'));
    PRODUCTS_MTIME = stat.mtimeMs;
  }
  return PRODUCTS_CACHE;
}

if (fs.existsSync(PRODUCTS_FILE)) {
  try {
    fs.watch(PRODUCTS_FILE, { persistent: false }, () => {
      // invalida cache em alterações
      PRODUCTS_CACHE = null;
    });
  } catch (_) {}
}

app.get('/api/products', (req, res) => {
  try {
    const data = loadProductsSync();
    res.set('Cache-Control', 'public, max-age=60');
    res.json(data);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'internal error' });
  }
});


// Contato
// Rate limit dedicado a /api/contact (antispam)
const contactLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1h
  max: 20, // até 20 envios/h por IP
  standardHeaders: true,
  legacyHeaders: false,
});

app.post('/api/contact', contactLimiter, async (req, res) => {
  const { name, email, message } = req.body || {};
  if (!name || !email || !message) return res.status(400).json({ error: 'name, email, message required' });
  try {
    const subject = `Contato do site — ${name}`;
    const text = `Nome: ${name}\nE-mail: ${email}\n\n${message}`;
    const html = `<p><strong>Nome:</strong> ${name}</p><p><strong>E-mail:</strong> ${email}</p><p>${message.replace(/\n/g, '<br>')}</p>`;
    await sendEmail({ to: MAIL_TO_CONTACT, subject, text, html });
    // loga mensagem de contato
    await logEvent({ ip: req.ip, action: 'contact_message', details: `from ${name} <${email}>` });
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'internal error' });
  }
});

// ------------------------
// Upload de imagem para a galeria (admin)
// A página admin.html utiliza /api/admin/upload-image para persistir as imagens da galeria.
// Este endpoint recebe um objeto JSON com os campos { filename, data } onde
// `data` é uma DataURL contendo a imagem (p.ex. "data:image/png;base64,...").
// Ele salva a imagem no diretório /uploads e retorna uma URL relativa para que o
// front-end possa referenciá-la. Apenas administradores podem acessar.
app.post('/api/admin/upload-image', requireRole('admin'), async (req, res) => {
  try {
    const { filename, data } = req.body || {};
    if (!filename || !data) {
      return res.status(400).json({ error: 'filename and data required' });
    }
    // Extrai o MIME e a parte base64 da DataURL
    const match = /^data:(.+);base64,(.+)$/.exec(data);
    if (!match) {
      return res.status(400).json({ error: 'invalid_dataurl' });
    }
    const mime = match[1];
    const base64 = match[2];
    // Permite somente uploads de imagens.  Se o MIME não começar com
    // 'image/', rejeitamos para prevenir upload de arquivos arbitrários.
    if (!/^image\//.test(mime)) {
      return res.status(400).json({ error: 'unsupported_media_type' });
    }
    // Determina extensão a partir do filename original ou do MIME
    const ext = path.extname(filename) ||
      (mime === 'image/png' ? '.png' : mime === 'image/jpeg' ? '.jpg' : '');
    const buf = Buffer.from(base64, 'base64');
    // Garante que o diretório uploads exista
    const uploadsDir = path.join(__dirname, 'uploads');
    if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir);
    // Gera um nome único para evitar conflitos
    const unique = Date.now().toString(36) + '-' + crypto.randomBytes(4).toString('hex') + ext;
    const dest = path.join(uploadsDir, unique);
    fs.writeFileSync(dest, buf);
    const url = '/uploads/' + unique;
    // Registra o upload como log de sistema
    await logEvent({ userId: req.user.id, ip: req.ip, action: 'upload_image', details: filename });
    return res.json({ url });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: 'internal error' });
  }
});

// ----------------------------------------------------------------------
// Cálculo de frete (mock)
//
// Este endpoint recebe um CEP via query string e retorna opções
// simuladas de frete. Em produção, substitua a lógica interna por
// chamadas a APIs reais (Correios, Melhor Envio, Frenet, etc.) e
// utilize os parâmetros adicionais (peso, dimensões ou lista de itens)
// conforme necessário.
app.get('/api/frete', (req, res) => {
  const { cep } = req.query;
  if (!cep) return res.status(400).json({ error: 'CEP obrigatório' });
  // Remove qualquer caractere não numérico
  const digits = String(cep).replace(/\D/g, '');
  // CEPs brasileiros possuem 8 dígitos
  if (digits.length !== 8) {
    return res.status(400).json({ error: 'CEP inválido' });
  }
  // Define algumas opções de frete fictícias.
  // Ajuste com base no peso, dimensões ou chamadas de API reais.
  const options = [
    { service: 'PAC', price: 15.9, prazo: 7 },
    { service: 'SEDEX', price: 29.9, prazo: 3 },
  ];
  res.json({ options });
});

// Expor o diretório de uploads como arquivos estáticos
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// ------------------------
// Vendas diárias (métrica)
// Retorna um array de objetos { date, total } com a soma das vendas por dia, ordenado pela data.
// Este endpoint é usado pela página admin.html para exibir o gráfico de vendas diárias.
app.get('/api/sales/daily', requireRole('admin'), async (req, res) => {
  try {
    const rows = await all(
      db,
      'SELECT date(created_at) AS date, SUM(total) AS total FROM orders GROUP BY date(created_at) ORDER BY date(created_at)'
    );
    res.json(rows || []);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'internal error' });
  }
});

// ------------------------
// Rotas de fallback para HTML
//
// O Express já serve arquivos estáticos via express.static, mas em alguns ambientes (especialmente
// no Windows ou quando o diretório contém caracteres especiais) a rota raiz `/` pode não entregar
// o `index.html` e requisições a páginas como `/login.html` resultam em "Cannot GET". Para tornar
// previsível o comportamento do servidor, definimos explicitamente a rota raiz e um padrão para
// qualquer caminho *.html que não pertence à API. Estas rotas devem vir após a declaração das
// rotas da API para que não haja colisão.
app.get('/', (req, res) => {
  const indexPath = path.join(__dirname, 'index.html');
  return res.sendFile(indexPath);
});

// Servir arquivos HTML públicos de forma segura.  Esta rota captura quaisquer
// URLs terminadas em .html que não iniciem com /api.  Para evitar
// vulnerabilidades de traversal de diretório, normalizamos a rota
// solicitada e verificamos se ela permanece dentro de __dirname.  Caso
// contrário, respondemos com 400 (Bad Request) para não expor arquivos
// fora da pasta da aplicação.  See: https://nodejs.org/api/path.html#pathnormalizepath
app.get(/^\/(?!api\/).+\.html$/, (req, res, next) => {
  // Remove a barra inicial
  const file = req.path.slice(1);
  // Constrói caminho absoluto e normaliza
  const resolved = path.normalize(path.join(__dirname, file));
  // Garante que o arquivo solicitado esteja dentro do diretório atual
  if (!resolved.startsWith(__dirname + path.sep)) {
    return res.status(400).end();
  }
  if (fs.existsSync(resolved)) {
    return res.sendFile(resolved);
  }
  return next();
});

// ------------------------
// Arquivos de SEO: sitemap.xml e robots.txt
// Servem o sitemap e o robots diretamente do diretório raiz
app.get('/sitemap.xml', (req, res) => {
  res.set('Content-Type', 'application/xml');
  fs.readFile(path.join(__dirname, 'sitemap.xml'), (err, data) => {
    if (err) return res.status(500).end();
    res.send(data);
  });
});
app.get('/robots.txt', (req, res) => {
  res.set('Content-Type', 'text/plain');
  fs.readFile(path.join(__dirname, 'robots.txt'), (err, data) => {
    if (err) return res.status(500).end();
    res.send(data);
  });
});

// ------------------------
// Estáticos (opcional) — útil para servir front local de build
// ------------------------
const PUBLIC_DIR = process.env.PUBLIC_DIR || path.join(__dirname, 'public');
if (fs.existsSync(PUBLIC_DIR)) {
  app.use(express.static(PUBLIC_DIR, { fallthrough: true, index: false }));
  app.get('*', (req, res, next) => {
    const indexHtml = path.join(PUBLIC_DIR, 'index.html');
    if (fs.existsSync(indexHtml)) return res.sendFile(indexHtml);
    next();
  });
}

// ------------------------
// Inicialização
// ------------------------
(async () => {
  try {
    await initDB();
    const server = http.createServer(app);

    // tarefa recorrente: limpa sessões expiradas a cada 1h
    setInterval(() => {
      // Em MySQL, comparações de datas podem ser feitas diretamente
      // utilizando NOW().  Remove sessões cujas expires_at passaram.
      run(db, 'DELETE FROM sessions WHERE expires_at < NOW()').catch(() => {});
    }, 60 * 60 * 1000);

    server.listen(PORT, () => {
      console.log(`🚀 Server listening on http://localhost:${PORT} [${NODE_ENV}]`);
      console.log('CORS allowed:', ALLOWED_ORIGINS.join(', '));
      if (!mailer) {
        console.log('✉️  SMTP não configurado — defina SMTP_HOST/SMTP_USER/SMTP_PASS para envio real.');
      }
    });

    // encerramento gracioso
    const shutdown = (signal) => {
      console.log(`\n${signal} recebido. Encerrando...`);
      server.close(() => {
        // Fechamos o pool MySQL antes de sair.  pool.end() retorna uma
        // promessa que espera que todas as conexões sejam liberadas.
        pool
          .end()
          .then(() => process.exit(0))
          .catch(() => process.exit(0));
      });
      // força saída após timeout
      setTimeout(() => process.exit(0), 5000).unref();
    };
    process.on('SIGTERM', () => shutdown('SIGTERM'));
    process.on('SIGINT', () => shutdown('SIGINT'));
  } catch (err) {
    console.error('Failed to start server:', err);
    process.exit(1);
  }
})();

// ------------------------
// Notas de Operação
// ------------------------
// 1) .env exemplo
// NODE_ENV=development
// PORT=3000
// MYSQL_HOST=localhost
// MYSQL_PORT=3306
// MYSQL_USER=root
// MYSQL_PASSWORD=your_password
// MYSQL_DATABASE=sandrinha
// ALLOWED_ORIGINS=http://localhost:5173,http://localhost:3000
// SESSION_TTL_HOURS=24
// SESSION_COOKIE=session_token
// MAIL_FROM=no-reply@sandrinhapeliculas3d.com
// MAIL_TO_CONTACT=contato@sandrinhapeliculas3d.com
// SMTP_HOST=smtp.resend.com
// SMTP_PORT=587
// SMTP_SECURE=false
// SMTP_USER=your_resend_smtp_user
// SMTP_PASS=your_resend_smtp_pass
// # Para SES, troque SMTP_HOST para email-smtp.<regiao>.amazonaws.com e credenciais SMTP da AWS
//
// 2) scripts sugeridos
//   "dev": "nodemon server.js",
//   "start": "node server.js"
//
// 3) criar products.json se ainda não existir
//   [
//     { "id": "p1", "name": "Película 3D Flor", "price": 19.9 },
//     { "id": "p2", "name": "Película 3D Geométrica", "price": 22.5 }
//   ]
//
// 4) produção (HTTPS)
//   - Atrás de proxy reverso (Nginx/Caddy) com TLS
//   - Defina NODE_ENV=production para ativar HSTS e cookies Secure
//
// 5) migração para Postgres
//   - Substituir sqlite3 por pg/pool; manter schema similar
