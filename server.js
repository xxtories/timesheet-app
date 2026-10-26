const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const path = require('path');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const nodemailer = require('nodemailer');

const app = express();
const db = new Database(process.env.DB_PATH || path.join(__dirname, 'app.db'));
const SECRET_KEY = process.env.JWT_SECRET;
if (!SECRET_KEY || Buffer.byteLength(SECRET_KEY) < 32) {
    throw new Error('JWT_SECRET must be configured with at least 32 bytes of random data.');
}

app.use(express.json());
app.use(cookieParser());
app.use((req, res, next) => {
    if (!req.path.startsWith('/api/') || ['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();

    if (req.get('sec-fetch-site') === 'cross-site') {
        return res.status(403).json({ error: 'Cross-site request rejected.' });
    }
    const origin = req.get('origin');
    if (origin) {
        try {
            if (new URL(origin).host !== req.get('host')) {
                return res.status(403).json({ error: 'Cross-site request rejected.' });
            }
        } catch (_) {
            return res.status(403).json({ error: 'Invalid request origin.' });
        }
    }
    next();
});
app.use(express.static(path.join(__dirname, 'public')));

// --- DATABASE SETUP (Runs once on startup) ---
db.exec(`
    CREATE TABLE IF NOT EXISTS Users (id INTEGER PRIMARY KEY, email TEXT, password TEXT, role TEXT);
    CREATE TABLE IF NOT EXISTS Workers (id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT);
    CREATE TABLE IF NOT EXISTS Projects (id INTEGER PRIMARY KEY, name TEXT, description TEXT, is_active INTEGER NOT NULL DEFAULT 1, is_completed INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS Clients (id INTEGER PRIMARY KEY, name TEXT);
    CREATE TABLE IF NOT EXISTS Project_Clients (project_id INTEGER, client_id INTEGER);
    CREATE TABLE IF NOT EXISTS Project_Workers (project_id INTEGER, worker_id INTEGER);
    CREATE TABLE IF NOT EXISTS Timesheet_Entries (
        id INTEGER PRIMARY KEY, worker_id INTEGER, project_id INTEGER, client_id INTEGER,
        date_worked TEXT, hours_worked REAL, status TEXT, submitted_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS Password_Reset_Tokens (
        token_hash TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        used_at INTEGER,
        FOREIGN KEY (user_id) REFERENCES Users(id)
    );
`);

const projectColumns = db.prepare('PRAGMA table_info(Projects)').all();
if (!projectColumns.some(column => column.name === 'is_active')) {
    db.exec('ALTER TABLE Projects ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1');
}
if (!projectColumns.some(column => column.name === 'is_completed')) {
    db.exec('ALTER TABLE Projects ADD COLUMN is_completed INTEGER NOT NULL DEFAULT 0');
}
const timesheetColumns = db.prepare('PRAGMA table_info(Timesheet_Entries)').all();
if (!timesheetColumns.some(column => column.name === 'rejection_reason')) {
    db.exec('ALTER TABLE Timesheet_Entries ADD COLUMN rejection_reason TEXT');
}
const userColumns = db.prepare('PRAGMA table_info(Users)').all();
if (!userColumns.some(column => column.name === 'auth_version')) {
    db.exec('ALTER TABLE Users ADD COLUMN auth_version INTEGER NOT NULL DEFAULT 0');
}

// Preserve legacy accounts while upgrading their plaintext passwords in place.
for (const user of db.prepare('SELECT id, password FROM Users').all()) {
    if (!/^\$2[aby]\$/.test(user.password || '')) {
        db.prepare('UPDATE Users SET password = ? WHERE id = ?')
            .run(bcrypt.hashSync(String(user.password || ''), 10), user.id);
    }
}

// --- AUTH MIDDLEWARE ---
function getCsrfToken(sessionToken) {
    return crypto.createHmac('sha256', SECRET_KEY)
        .update(`csrf-v1:${sessionToken}`)
        .digest('base64url');
}

function setCsrfCookie(res, sessionToken) {
    res.cookie('csrfToken', getCsrfToken(sessionToken), {
        httpOnly: false,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: 8 * 60 * 60 * 1000,
        path: '/'
    });
}

function hasValidCsrfToken(req, sessionToken) {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return true;
    const expected = Buffer.from(getCsrfToken(sessionToken));
    const cookieToken = Buffer.from(String(req.cookies.csrfToken || ''));
    const headerToken = Buffer.from(String(req.get('x-csrf-token') || ''));
    return cookieToken.length === expected.length &&
        headerToken.length === expected.length &&
        crypto.timingSafeEqual(cookieToken, expected) &&
        crypto.timingSafeEqual(headerToken, expected);
}

const authenticate = (req, res, next) => {
    const token = req.cookies.token;
    if (!token) return res.status(401).json({ error: 'Unauthorized' });
    try {
        const decoded = jwt.verify(token, SECRET_KEY);
        if (['GET', 'HEAD', 'OPTIONS'].includes(req.method) && req.cookies.csrfToken !== getCsrfToken(token)) {
            setCsrfCookie(res, token);
        } else if (!hasValidCsrfToken(req, token)) {
            return res.status(403).json({ error: 'CSRF validation failed.' });
        }
        const user = db.prepare('SELECT id, role, auth_version FROM Users WHERE id = ?').get(decoded.id);
        if (!user || Number(decoded.authVersion || 0) !== Number(user.auth_version)) {
            return res.status(401).json({ error: 'Unauthorized' });
        }
        let workerId = null;
        let name = 'Admin';
        if (user.role === 'worker') {
            const linkedWorkers = db.prepare('SELECT id, name FROM Workers WHERE user_id = ?').all(user.id);
            if (linkedWorkers.length !== 1) {
                return res.status(403).json({ error: 'Worker account is not linked to exactly one worker record.' });
            }
            const worker = linkedWorkers[0];
            workerId = worker.id;
            name = worker.name;
        }
        req.user = { id: user.id, role: user.role, workerId, name };
        next();
    } catch (err) {
        res.status(401).json({ error: 'Invalid Token' });
    }
};

const RESET_TOKEN_TTL_MS = 30 * 60 * 1000;
const RESET_RATE_WINDOW_MS = 15 * 60 * 1000;
const resetRequestLimits = new Map();
function consumeResetLimit(key, limit, now = Date.now()) {
    const current = resetRequestLimits.get(key) || { count: 0, expiresAt: now + RESET_RATE_WINDOW_MS };
    if (current.expiresAt <= now) {
        current.count = 0;
        current.expiresAt = now + RESET_RATE_WINDOW_MS;
    }
    current.count += 1;
    resetRequestLimits.set(key, current);
    if (resetRequestLimits.size > 10000) {
        for (const [entryKey, value] of resetRequestLimits) {
            if (value.expiresAt <= now) resetRequestLimits.delete(entryKey);
        }
    }
    return current.count <= limit;
}

function getResetMailer() {
    const { SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD } = process.env;
    const port = Number(SMTP_PORT);
    if (!SMTP_HOST || !Number.isInteger(port) || port < 1 || port > 65535 ||
        !SMTP_USER || !SMTP_PASSWORD || !process.env.SMTP_FROM) return null;
    return nodemailer.createTransport({
        host: SMTP_HOST,
        port,
        secure: process.env.SMTP_SECURE === 'true',
        auth: { user: SMTP_USER, pass: SMTP_PASSWORD },
        authMethod: 'LOGIN'
    });
}

const CLIENT_DAILY_LIMIT_MINUTES = 10 * 60;

function isValidDateOnly(value) {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
    const parsed = new Date(`${value}T00:00:00.000Z`);
    return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

function countWeekdaysInclusive(start, end) {
    let count = 0;
    for (let day = new Date(`${start}T00:00:00.000Z`), last = new Date(`${end}T00:00:00.000Z`); day <= last; day.setUTCDate(day.getUTCDate() + 1)) {
        const weekday = day.getUTCDay();
        if (weekday !== 0 && weekday !== 6) count++;
    }
    return count;
}

function getClientDailyEntries(clientId, date, excludedEntryId = null) {
    const sql = `
        SELECT t.id, t.worker_id, t.project_id, t.client_id, t.date_worked,
               t.hours_worked, t.status, w.name as worker_name,
               p.name as project_name, c.name as client_name
        FROM Timesheet_Entries t
        JOIN Workers w ON w.id = t.worker_id
        JOIN Projects p ON p.id = t.project_id
        JOIN Clients c ON c.id = t.client_id
        WHERE t.client_id = ? AND t.date_worked = ?
          AND t.status NOT IN ('Rejected', 'Fired')
          ${excludedEntryId === null ? '' : 'AND t.id != ?'}
        ORDER BY t.submitted_at ASC, t.id ASC
    `;
    return excludedEntryId === null
        ? db.prepare(sql).all(clientId, date)
        : db.prepare(sql).all(clientId, date, excludedEntryId);
}

function makeClientDailyLimitDetails(clientId, date, requestedMinutes, existingEntries) {
    const existingMinutes = existingEntries.reduce(
        (total, entry) => total + Math.round(Number(entry.hours_worked) * 60),
        0
    );
    return {
        clientId,
        clientName: existingEntries[0]?.client_name || db.prepare('SELECT name FROM Clients WHERE id = ?').get(clientId)?.name || 'Client',
        date,
        limitMinutes: CLIENT_DAILY_LIMIT_MINUTES,
        existingMinutes,
        requestedMinutes,
        remainingMinutes: Math.max(0, CLIENT_DAILY_LIMIT_MINUTES - existingMinutes),
        existingEntries
    };
}

// --- API ROUTES ---
const RESET_GENERIC_RESPONSE = {
    message: 'If a worker account matches that email, password reset instructions will be sent shortly.'
};

app.post('/api/password/forgot', (req, res) => {
    const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase().slice(0, 254) : '';
    const ipKey = `ip:${req.ip || 'unknown'}`;
    const emailKey = `email:${crypto.createHash('sha256').update(email).digest('hex')}`;
    const allowed = consumeResetLimit(ipKey, 10) && consumeResetLimit(emailKey, 3);
    if (!allowed) return res.json(RESET_GENERIC_RESPONSE);

    const user = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
        ? db.prepare("SELECT id FROM Users WHERE email = ? COLLATE NOCASE AND role = 'worker'").get(email)
        : null;
    const mailer = getResetMailer();
    const baseUrl = process.env.APP_BASE_URL;
    let parsedBaseUrl;
    try {
        parsedBaseUrl = new URL(baseUrl);
        if (!['http:', 'https:'].includes(parsedBaseUrl.protocol)) parsedBaseUrl = null;
    } catch (_) {
        parsedBaseUrl = null;
    }

    if (user && mailer && parsedBaseUrl) {
        const rawToken = crypto.randomBytes(32).toString('hex');
        const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
        const now = Date.now();
        db.prepare("DELETE FROM Password_Reset_Tokens WHERE user_id = ? AND used_at IS NULL").run(user.id);
        db.prepare('DELETE FROM Password_Reset_Tokens WHERE expires_at <= ?').run(now);
        db.prepare('INSERT INTO Password_Reset_Tokens (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
            .run(tokenHash, user.id, now + RESET_TOKEN_TTL_MS);
        const resetUrl = new URL('/', parsedBaseUrl);
        resetUrl.searchParams.set('resetToken', rawToken);
        mailer.sendMail({
            from: process.env.SMTP_FROM,
            to: email,
            subject: 'Reset your TimePortal password',
            text: `Use this single-use link to reset your password within 30 minutes:\n\n${resetUrl.toString()}\n\nIf you did not request a reset, you can ignore this email.`,
            html: `<p>Use this single-use link to reset your password within 30 minutes:</p><p><a href="${resetUrl.toString()}">Reset password</a></p><p>If you did not request a reset, you can ignore this email.</p>`
        }).catch(() => {
            db.prepare('DELETE FROM Password_Reset_Tokens WHERE token_hash = ?').run(tokenHash);
            console.error('Password reset email delivery failed.');
        });
    }
    res.json(RESET_GENERIC_RESPONSE);
});

app.post('/api/password/reset', (req, res) => {
    const { token, password } = req.body;
    if (typeof token !== 'string' || !/^[a-f0-9]{64}$/i.test(token) ||
        typeof password !== 'string' || password.length < 8 || Buffer.byteLength(password, 'utf8') > 72) {
        return res.status(400).json({ error: 'The reset link is invalid or expired, or the new password does not meet requirements.' });
    }
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    const passwordHash = bcrypt.hashSync(password, 12);
    const resetPassword = db.transaction(() => {
        const reset = db.prepare(`
            SELECT t.user_id FROM Password_Reset_Tokens t
            JOIN Users u ON u.id = t.user_id AND u.role = 'worker'
            WHERE t.token_hash = ? AND t.used_at IS NULL AND t.expires_at > ?
        `).get(tokenHash, Date.now());
        if (!reset) return false;
        const usedAt = Date.now();
        const consumed = db.prepare(`
            UPDATE Password_Reset_Tokens SET used_at = ?
            WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
        `).run(usedAt, tokenHash, usedAt);
        if (!consumed.changes) return false;
        db.prepare('UPDATE Users SET password = ?, auth_version = auth_version + 1 WHERE id = ?')
            .run(passwordHash, reset.user_id);
        db.prepare('UPDATE Password_Reset_Tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL')
            .run(usedAt, reset.user_id);
        return true;
    }).immediate();
    if (!resetPassword) {
        return res.status(400).json({ error: 'The reset link is invalid or expired, or the new password does not meet requirements.' });
    }
    res.json({ success: true, message: 'Password updated. You can now sign in.' });
});

app.post('/api/login', (req, res) => {
    const { email, password } = req.body;
    const user = db.prepare('SELECT * FROM Users WHERE email = ? COLLATE NOCASE').get(String(email || '').trim().toLowerCase());
    const passwordMatches = user && typeof password === 'string' && bcrypt.compareSync(password, user.password);
    if (!passwordMatches) return res.status(401).json({ error: 'Invalid credentials' });

    let workerId = null;
    let name = 'Admin';
    if (user.role === 'worker') {
        const linkedWorkers = db.prepare('SELECT id, name FROM Workers WHERE user_id = ?').all(user.id);
        if (linkedWorkers.length !== 1) {
            return res.status(403).json({ error: 'Worker account is not linked to exactly one worker record.' });
        }
        const worker = linkedWorkers[0];
        workerId = worker.id;
        name = worker.name;
    }

    const token = jwt.sign({ id: user.id, authVersion: user.auth_version }, SECRET_KEY, { expiresIn: '8h' });
    const cookieOptions = {
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: 8 * 60 * 60 * 1000,
        path: '/'
    };
    res.cookie('token', token, {
        httpOnly: true,
        ...cookieOptions
    });
    setCsrfCookie(res, token);
    res.json({ role: user.role, name });
});

app.get('/api/worker/dashboard', authenticate, (req, res) => {
    if (req.user.role !== 'worker') return res.status(403).json({ error: 'Forbidden' });

    const workerId = req.user.workerId;

    const totalHours = db.prepare("SELECT COALESCE(SUM(hours_worked), 0) as total FROM Timesheet_Entries WHERE worker_id = ? AND status != 'Fired'").get(workerId).total;
    const daysWorked = db.prepare("SELECT COUNT(DISTINCT date_worked) as total FROM Timesheet_Entries WHERE worker_id = ? AND status != 'Fired'").get(workerId).total;
    const projectsCount = db.prepare(`
        SELECT COUNT(DISTINCT p.id) as total
        FROM Project_Workers pw
        JOIN Projects p ON p.id = pw.project_id
        WHERE pw.worker_id = ? AND p.is_active = 1 AND p.is_completed = 0
    `).get(workerId).total;
    const clientsCount = db.prepare("SELECT COUNT(DISTINCT client_id) as total FROM Timesheet_Entries WHERE worker_id = ? AND status != 'Fired'").get(workerId).total;

    const projects = db.prepare(`
        SELECT p.id, p.name, p.description,
        (SELECT COALESCE(SUM(hours_worked), 0) FROM Timesheet_Entries WHERE project_id = p.id AND worker_id = ? AND status != 'Fired') as hours_logged
        FROM Projects p
        JOIN Project_Workers pw ON p.id = pw.project_id
        WHERE pw.worker_id = ? AND p.is_active = 1 AND p.is_completed = 0
    `).all(workerId, workerId);

    const completedProjects = db.prepare(`
        SELECT p.id, p.name, p.description,
        (SELECT COALESCE(SUM(hours_worked), 0) FROM Timesheet_Entries WHERE project_id = p.id AND worker_id = ? AND status != 'Fired') as hours_logged
        FROM Projects p
        JOIN Project_Workers pw ON p.id = pw.project_id
        WHERE pw.worker_id = ? AND p.is_active = 1 AND p.is_completed = 1
        ORDER BY p.name COLLATE NOCASE
    `).all(workerId, workerId);

    res.json({ stats: { totalHours, daysWorked, projectsCount, clientsCount }, projects, completedProjects });
});

app.get('/api/projects/:id/clients', authenticate, (req, res) => {
    if (!['worker', 'admin'].includes(req.user.role)) return res.status(403).json({ error: 'Forbidden' });
    if (req.user.role === 'worker') {
        const assigned = db.prepare(`
            SELECT p.is_completed FROM Project_Workers pw
            JOIN Projects p ON p.id = pw.project_id AND p.is_active = 1
            WHERE pw.project_id = ? AND pw.worker_id = ?
        `).get(req.params.id, req.user.workerId);
        if (!assigned) return res.status(403).json({ error: 'You are not assigned to this project.' });
        if (assigned.is_completed) return res.status(409).json({ error: 'This project is completed and no longer accepts time entries.' });
    }
    const clients = db.prepare(`
        SELECT c.id, c.name FROM Clients c
        JOIN Project_Clients pc ON c.id = pc.client_id
        JOIN Projects p ON p.id = pc.project_id
        WHERE pc.project_id = ? AND p.is_active = 1
          AND (p.is_completed = 0 OR ? = 'admin')
          AND (? = 'admin' OR NOT EXISTS (
              SELECT 1 FROM Timesheet_Entries t
              WHERE t.client_id = c.id AND t.status = 'Fired'
          ))
    `).all(req.params.id, req.user.role, req.user.role);
    res.json(clients);
});

app.post('/api/timesheets', authenticate, (req, res) => {
    if (req.user.role !== 'worker') return res.status(403).json({ error: 'Forbidden' });

    const projectId = Number(req.body.projectId);
    const clientId = Number(req.body.clientId);
    const date = req.body.date;
    const hours = Number(req.body.hours);
    const dateValue = typeof date === 'string' ? new Date(`${date}T00:00:00.000Z`) : null;
    if (!Number.isInteger(projectId) || !Number.isInteger(clientId)) {
        return res.status(400).json({ error: 'Select a valid project and client.' });
    }
    if (!dateValue || Number.isNaN(dateValue.getTime()) || dateValue.toISOString().slice(0, 10) !== date) {
        return res.status(400).json({ error: 'Enter a valid work date.' });
    }
    if (!Number.isFinite(hours) || hours <= 0 || hours > 24) {
        return res.status(400).json({ error: 'Time must be greater than 0 and no more than 24 hours.' });
    }
    const submitEntry = db.transaction(() => {
        const assignment = db.prepare(`
            SELECT p.is_completed,
                   NOT EXISTS (
                       SELECT 1 FROM Timesheet_Entries t
                       WHERE t.client_id = ? AND t.status = 'Fired'
                   ) AS client_is_active
            FROM Project_Workers pw
            JOIN Projects p ON p.id = pw.project_id AND p.is_active = 1
            JOIN Project_Clients pc ON pc.project_id = p.id AND pc.client_id = ?
            WHERE pw.worker_id = ? AND pw.project_id = ?
        `).get(clientId, clientId, req.user.workerId, projectId);
        if (assignment && assignment.is_completed) {
            return { error: 'This project is completed and no longer accepts time entries.', status: 409 };
        }
        if (!assignment || !assignment.client_is_active) {
            return { error: 'You must be assigned to the active project and selected client.', status: 403 };
        }

        const existingEntries = getClientDailyEntries(clientId, date);
        const workerEntries = existingEntries.filter(entry => entry.worker_id === req.user.workerId);
        if (workerEntries.length) {
            return {
                error: 'You already have a timesheet entry for this client and date.',
                status: 409,
                existingEntries: workerEntries
            };
        }

        const requestedMinutes = Math.round(hours * 60);
        const clientDailyLimit = makeClientDailyLimitDetails(clientId, date, requestedMinutes, existingEntries);
        if (clientDailyLimit.existingMinutes + requestedMinutes > CLIENT_DAILY_LIMIT_MINUTES) {
            return {
                error: 'This entry would exceed the 10-hour daily limit for this client.',
                status: 409,
                clientDailyLimit
            };
        }

        db.prepare(`INSERT INTO Timesheet_Entries (worker_id, project_id, client_id, date_worked, hours_worked, status)
                    VALUES (?, ?, ?, ?, ?, 'Submitted')`)
          .run(req.user.workerId, projectId, clientId, date, hours);
        return { success: true };
    }).immediate();

    if (!submitEntry.success) {
        const { status, ...details } = submitEntry;
        return res.status(status).json(details);
    }
    res.json({ success: true });
});

// Get Worker Timesheet History (Line-by-line)
app.get('/api/worker/timesheets', authenticate, (req, res) => {
    if (req.user.role !== 'worker') return res.status(403).json({ error: "Forbidden" });

    const entries = db.prepare(`
        SELECT t.id, t.project_id, t.client_id, t.date_worked, p.name as project_name, c.name as client_name, t.hours_worked, t.status
        FROM Timesheet_Entries t
        JOIN Projects p ON t.project_id = p.id
        JOIN Clients c ON t.client_id = c.id
        WHERE t.worker_id = ?
        ORDER BY t.date_worked DESC
    `).all(req.user.workerId);

    res.json(entries);
});

app.put('/api/worker/timesheets/:id', authenticate, (req, res) => {
    if (req.user.role !== 'worker') return res.status(403).json({ error: 'Forbidden' });

    const entry = db.prepare('SELECT id, status FROM Timesheet_Entries WHERE id = ? AND worker_id = ?')
        .get(req.params.id, req.user.workerId);
    if (!entry) return res.status(404).json({ error: 'Timesheet entry not found.' });
    if (!['Submitted', 'Rejected', 'Approved'].includes(entry.status)) {
        return res.status(409).json({ error: 'Fired entries cannot be edited.' });
    }

    const projectId = Number(req.body.projectId);
    const clientId = Number(req.body.clientId);
    const date = req.body.date;
    const hours = Number(req.body.hours);
    const dateValue = typeof date === 'string' ? new Date(`${date}T00:00:00.000Z`) : null;
    if (!Number.isInteger(projectId) || !Number.isInteger(clientId)) {
        return res.status(400).json({ error: 'Select a valid project and client.' });
    }
    if (!dateValue || Number.isNaN(dateValue.getTime()) || dateValue.toISOString().slice(0, 10) !== date) {
        return res.status(400).json({ error: 'Enter a valid work date.' });
    }
    if (!Number.isFinite(hours) || hours <= 0 || hours > 24) {
        return res.status(400).json({ error: 'Time must be greater than 0 and no more than 24 hours.' });
    }
    const updateEntry = db.transaction(() => {
        const currentEntry = db.prepare('SELECT id, status FROM Timesheet_Entries WHERE id = ? AND worker_id = ?')
            .get(entry.id, req.user.workerId);
        if (!currentEntry) return { error: 'Timesheet entry not found.', status: 404 };
        if (!['Submitted', 'Rejected', 'Approved'].includes(currentEntry.status)) {
            return { error: 'Fired entries cannot be edited.', status: 409 };
        }

        const assignment = db.prepare(`
            SELECT p.is_completed,
                   NOT EXISTS (
                       SELECT 1 FROM Timesheet_Entries t
                       WHERE t.client_id = ? AND t.status = 'Fired'
                   ) AS client_is_active
            FROM Project_Workers pw
            JOIN Projects p ON p.id = pw.project_id AND p.is_active = 1
            JOIN Project_Clients pc ON pc.project_id = p.id AND pc.client_id = ?
            WHERE pw.worker_id = ? AND pw.project_id = ?
        `).get(clientId, clientId, req.user.workerId, projectId);
        if (assignment && assignment.is_completed) {
            return { error: 'This project is completed and no longer accepts time entries.', status: 409 };
        }
        if (!assignment || !assignment.client_is_active) {
            return { error: 'You must be assigned to the active project and selected client.', status: 403 };
        }

        const existingEntries = getClientDailyEntries(clientId, date, currentEntry.id);
        const workerEntries = existingEntries.filter(existing => existing.worker_id === req.user.workerId);
        if (workerEntries.length) {
            return {
                error: 'Another entry already exists for this client and date.',
                status: 409,
                existingEntries: workerEntries
            };
        }

        const requestedMinutes = Math.round(hours * 60);
        const clientDailyLimit = makeClientDailyLimitDetails(clientId, date, requestedMinutes, existingEntries);
        if (clientDailyLimit.existingMinutes + requestedMinutes > CLIENT_DAILY_LIMIT_MINUTES) {
            return {
                error: 'This edit would exceed the 10-hour daily limit for this client.',
                status: 409,
                clientDailyLimit
            };
        }

        db.prepare(`
            UPDATE Timesheet_Entries
            SET project_id = ?, client_id = ?, date_worked = ?, hours_worked = ?, status = 'Submitted', rejection_reason = NULL, submitted_at = CURRENT_TIMESTAMP
            WHERE id = ? AND worker_id = ?
        `).run(projectId, clientId, date, hours, currentEntry.id, req.user.workerId);
        return { success: true };
    }).immediate();

    if (!updateEntry.success) {
        const { status, ...details } = updateEntry;
        return res.status(status).json(details);
    }
    res.json({ success: true });
});

app.delete('/api/worker/timesheets/:id', authenticate, (req, res) => {
    if (req.user.role !== 'worker') return res.status(403).json({ error: 'Forbidden' });

    const entry = db.prepare('SELECT id, status FROM Timesheet_Entries WHERE id = ? AND worker_id = ?')
        .get(req.params.id, req.user.workerId);
    if (!entry) return res.status(404).json({ error: 'Timesheet entry not found.' });
    if (!['Submitted', 'Rejected'].includes(entry.status)) {
        return res.status(409).json({ error: 'Only submitted or rejected entries can be deleted.' });
    }

    db.prepare('DELETE FROM Timesheet_Entries WHERE id = ? AND worker_id = ?')
        .run(entry.id, req.user.workerId);
    res.json({ success: true });
});

// Get Worker Profile Breakdown (Aggregated stats)
app.get('/api/worker/breakdown', authenticate, (req, res) => {
    if (req.user.role !== 'worker') return res.status(403).json({ error: "Forbidden" });

    const workerId = req.user.workerId;
    const { start, end } = req.query;
    const hasDateRange = Boolean(start || end);
    if (hasDateRange && (!isValidDateOnly(start) || !isValidDateOnly(end) || start > end)) {
        return res.status(400).json({ error: 'A valid start and end date are required.' });
    }
    const dateFilter = hasDateRange ? 'AND t.date_worked BETWEEN ? AND ?' : '';
    const dateParams = hasDateRange ? [start, end] : [];
    const workingDays = hasDateRange ? countWeekdaysInclusive(start, end) : null;

    // Include fired entries so the profile can show invalidated time separately.
    const projectBreakdown = db.prepare(`
        SELECT p.id as project_id, p.name as project_name,
               COALESCE(SUM(CASE WHEN t.status != 'Fired' THEN t.hours_worked ELSE 0 END), 0) as hours,
               COALESCE(SUM(CASE WHEN t.status = 'Fired' THEN t.hours_worked ELSE 0 END), 0) as fired_hours,
               COUNT(DISTINCT CASE WHEN t.status != 'Fired' THEN t.client_id END) as clients,
               COUNT(DISTINCT CASE
                   WHEN t.status != 'Fired' AND strftime('%w', t.date_worked) BETWEEN '1' AND '5'
                   THEN t.date_worked
               END) as days_worked
        FROM Timesheet_Entries t
        JOIN Projects p ON t.project_id = p.id
        WHERE t.worker_id = ? ${dateFilter}
        GROUP BY p.id
        ORDER BY p.name COLLATE NOCASE
    `).all(workerId, ...dateParams).map(project => ({
        ...project,
        missed_days: workingDays === null ? null : Math.max(0, workingDays - project.days_worked)
    }));

    // Group by client and project, separating valid and fired hours.
    const clientBreakdown = db.prepare(`
        SELECT c.id as client_id, t.project_id, c.name as client_name, p.name as project_name,
               COALESCE(SUM(CASE WHEN t.status != 'Fired' THEN t.hours_worked ELSE 0 END), 0) as hours,
               COALESCE(SUM(CASE WHEN t.status = 'Fired' THEN t.hours_worked ELSE 0 END), 0) as fired_hours,
               COUNT(DISTINCT CASE WHEN t.status != 'Fired' THEN t.date_worked END) as days,
               COUNT(DISTINCT CASE
                   WHEN t.status != 'Fired' AND strftime('%w', t.date_worked) BETWEEN '1' AND '5'
                   THEN t.date_worked
               END) as days_worked
        FROM Timesheet_Entries t
        JOIN Clients c ON t.client_id = c.id
        JOIN Projects p ON t.project_id = p.id
        WHERE t.worker_id = ? ${dateFilter}
        GROUP BY c.id, p.id
        ORDER BY p.name COLLATE NOCASE, c.name COLLATE NOCASE
    `).all(workerId, ...dateParams).map(client => ({
        ...client,
        missed_days: workingDays === null ? null : Math.max(0, workingDays - client.days_worked)
    }));

    res.json({
        projectBreakdown,
        clientBreakdown,
        start: hasDateRange ? start : null,
        end: hasDateRange ? end : null,
        workingDays
    });
});

// --- ADMIN ROUTES ---

// 1. Admin Global Dashboard
app.get('/api/admin/dashboard', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });

    const { start, end } = req.query;
    if (start || end) {
        if (!start || !end || !/^\d{4}-\d{2}-\d{2}$/.test(start) || !/^\d{4}-\d{2}-\d{2}$/.test(end) || start > end) {
            return res.status(400).json({ error: "A valid start and end date are required." });
        }

        const stats = db.prepare(`
            SELECT COUNT(DISTINCT worker_id) as totalWorkers,
                   COUNT(DISTINCT project_id) as totalProjects,
                   COUNT(DISTINCT client_id) as totalClients,
                   COALESCE(SUM(hours_worked), 0) as totalHours
            FROM Timesheet_Entries
            WHERE date_worked >= ? AND date_worked <= ? AND status != 'Fired'
        `).get(start, end);

        const projects = db.prepare(`
            SELECT p.id, p.name,
                   COUNT(DISTINCT t.worker_id) as workers_count,
                   COUNT(DISTINCT t.client_id) as clients_count,
                   COALESCE(SUM(t.hours_worked), 0) as total_hours
            FROM Projects p
            JOIN Timesheet_Entries t ON t.project_id = p.id
            WHERE t.date_worked >= ? AND t.date_worked <= ? AND t.status != 'Fired'
            GROUP BY p.id
            ORDER BY total_hours DESC, p.name ASC
        `).all(start, end);

        return res.json({ stats, projects });
    }

    const stats = {
        totalWorkers: db.prepare("SELECT COUNT(*) as c FROM Workers").get().c,
        totalProjects: db.prepare("SELECT COUNT(*) as c FROM Projects WHERE is_active = 1").get().c,
        totalClients: db.prepare("SELECT COUNT(*) as c FROM Clients").get().c,
        totalHours: db.prepare("SELECT COALESCE(SUM(hours_worked), 0) as c FROM Timesheet_Entries WHERE status != 'Fired'").get().c
    };

    const requestedProjectView = req.query.view;
    const projectView = ['active', 'completed', 'archived'].includes(requestedProjectView)
        ? requestedProjectView
        : req.query.archived === 'true' ? 'archived' : 'active';
    const projects = db.prepare(`
        SELECT p.id, p.name, p.is_active, p.is_completed,
        (SELECT COUNT(DISTINCT worker_id) FROM Project_Workers WHERE project_id = p.id) as workers_count,
        (SELECT COUNT(DISTINCT client_id) FROM Project_Clients WHERE project_id = p.id) as clients_count,
        (SELECT COALESCE(SUM(hours_worked), 0) FROM Timesheet_Entries WHERE project_id = p.id AND status != 'Fired') as total_hours,
        (SELECT COUNT(*) FROM Timesheet_Entries WHERE project_id = p.id) as timesheet_count
        FROM Projects p
        WHERE (? = 'archived' AND p.is_active = 0)
           OR (? = 'completed' AND p.is_active = 1 AND p.is_completed = 1)
           OR (? = 'active' AND p.is_active = 1 AND p.is_completed = 0)
        ORDER BY p.name COLLATE NOCASE
    `).all(projectView, projectView, projectView);

    res.json({ stats, projects });
});

// 2. Admin Project Drilldown (Who worked on it?)
app.get('/api/admin/projects/:id', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });

    const { start, end } = req.query;
    const hasDateRange = Boolean(start || end);
    if (hasDateRange && (!isValidDateOnly(start) || !isValidDateOnly(end) || start > end)) {
        return res.status(400).json({ error: 'A valid start and end date are required.' });
    }

    const project = db.prepare("SELECT * FROM Projects WHERE id = ?").get(req.params.id);
    if (!project) return res.status(404).json({ error: 'Project not found.' });
    const dateFilter = hasDateRange ? 'AND t.date_worked BETWEEN ? AND ?' : '';
    const dateParams = hasDateRange ? [start, end] : [];
    const workers = db.prepare(`
        SELECT w.id, w.name as worker_name, u.email,
               COUNT(DISTINCT t.client_id) as clients_worked_with,
               COALESCE(SUM(t.hours_worked), 0) as hours
        FROM Timesheet_Entries t
        JOIN Workers w ON w.id = t.worker_id
        JOIN Users u ON u.id = w.user_id
        WHERE t.project_id = ? AND t.status != 'Fired' ${dateFilter}
        GROUP BY w.id
        ORDER BY hours DESC, w.name COLLATE NOCASE
    `).all(req.params.id, ...dateParams);

    res.json({ project, workers, start: hasDateRange ? start : null, end: hasDateRange ? end : null });
});

// 3. Admin Client Drilldown (Who worked for this client?)
app.get('/api/admin/clients', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });
    res.json(db.prepare(`
        SELECT c.* FROM Clients c
        WHERE EXISTS (SELECT 1 FROM Project_Clients pc WHERE pc.client_id = c.id)
        ORDER BY c.name COLLATE NOCASE
    `).all());
});

app.get('/api/admin/clients/assignments', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
    const assignments = db.prepare(`
        SELECT c.id as client_id, c.name as client_name,
               p.id as project_id, p.name as project_name, p.is_active,
               CASE
                   WHEN EXISTS (SELECT 1 FROM Timesheet_Entries t WHERE t.client_id = c.id AND t.status = 'Fired')
                   THEN 'Fired' ELSE 'Active'
               END AS client_status
        FROM Project_Clients pc
        JOIN Clients c ON c.id = pc.client_id
        JOIN Projects p ON p.id = pc.project_id
        ORDER BY c.name COLLATE NOCASE, p.name COLLATE NOCASE
    `).all();
    res.json(assignments);
});

app.get('/api/admin/clients/:id', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });
    
    const client = db.prepare("SELECT * FROM Clients WHERE id = ?").get(req.params.id);
    if (!client) return res.status(404).json({ error: 'Client not found.' });
    const records = db.prepare(`
        SELECT w.name as worker_name, p.name as project_name, 
               COUNT(DISTINCT t.date_worked) as days, 
               SUM(t.hours_worked) as hours
        FROM Timesheet_Entries t
        JOIN Workers w ON t.worker_id = w.id
        JOIN Projects p ON t.project_id = p.id
        WHERE t.client_id = ?
        GROUP BY w.id, p.id
    `).all(req.params.id);
    const projects = db.prepare(`
        SELECT p.id, p.name, p.is_active,
               CASE
                   WHEN EXISTS (SELECT 1 FROM Timesheet_Entries t WHERE t.client_id = ? AND t.status = 'Fired')
                   THEN 'Fired' ELSE 'Active'
               END AS client_status
        FROM Projects p
        JOIN Project_Clients pc ON pc.project_id = p.id
        WHERE pc.client_id = ? AND p.is_active = 1
        ORDER BY p.name COLLATE NOCASE
    `).all(req.params.id, req.params.id);

    res.json({ client, records, projects });
});

app.delete('/api/admin/clients/:id/projects/:projectId', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
    const removed = db.prepare('DELETE FROM Project_Clients WHERE client_id = ? AND project_id = ?')
        .run(req.params.id, req.params.projectId);
    if (!removed.changes) return res.status(404).json({ error: 'Client is not assigned to that project.' });
    res.json({ success: true });
});

// 4. Admin Timesheet Review (List & Approve/Reject)
app.get('/api/admin/timesheets', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });
    const entries = db.prepare(`
        SELECT t.id, w.name as worker_name, p.name as project_name, c.name as client_name, 
             t.date_worked, t.hours_worked, t.status, t.rejection_reason,
             t.submitted_at, substr(t.submitted_at, 1, 10) as submitted_date
        FROM Timesheet_Entries t
        JOIN Workers w ON t.worker_id = w.id
        JOIN Projects p ON t.project_id = p.id
        JOIN Clients c ON t.client_id = c.id
        ORDER BY t.submitted_at DESC
    `).all();
    res.json(entries);
});

app.post('/api/admin/timesheets/:id/status', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });
    const { status, reason } = req.body;
    if (!['Approved', 'Rejected'].includes(status)) return res.status(400).json({ error: 'Status must be Approved or Rejected.' });
    const updated = db.prepare("UPDATE Timesheet_Entries SET status = ?, rejection_reason = ? WHERE id = ? AND status = 'Submitted'")
      .run(status, reason || null, req.params.id);
    if (!updated.changes) return res.status(409).json({ error: 'This timesheet is no longer pending review.' });
    res.json({ success: true });
});

app.delete('/api/admin/timesheets/:id', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
    const entry = db.prepare('SELECT id, status FROM Timesheet_Entries WHERE id = ?').get(req.params.id);
    if (!entry) return res.status(404).json({ error: 'Timesheet entry not found.' });
    if (entry.status === 'Fired') {
        return res.status(409).json({ error: 'Fired entries are retained in history and cannot be permanently deleted.' });
    }

    db.prepare('DELETE FROM Timesheet_Entries WHERE id = ?').run(entry.id);
    res.json({ success: true });
});

app.post('/api/admin/timesheets/bulk-status', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });

    const { ids, status, reason } = req.body;
    if (!Array.isArray(ids) || !ids.length || ids.some(id => !Number.isInteger(Number(id)) || Number(id) <= 0)) {
        return res.status(400).json({ error: 'Select at least one valid timesheet entry.' });
    }
    if (!['Approved', 'Rejected'].includes(status)) {
        return res.status(400).json({ error: 'Status must be Approved or Rejected.' });
    }

    const uniqueIds = [...new Set(ids.map(Number))];
    const placeholders = uniqueIds.map(() => '?').join(', ');
    const updated = db.prepare(`
        UPDATE Timesheet_Entries
        SET status = ?, rejection_reason = ?
        WHERE status = 'Submitted' AND id IN (${placeholders})
    `).run(status, status === 'Rejected' ? String(reason || '').trim() || null : null, ...uniqueIds);

    res.json({ success: true, updatedCount: updated.changes });
});

// --- ADMIN MANAGEMENT ROUTES (PROJECTS, WORKERS, CLIENTS) ---

// Get all global workers
app.get('/api/admin/workers', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });
    res.json(db.prepare("SELECT * FROM Workers").all());
});

// Create a new Project
app.post('/api/admin/projects', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });
    const { name, description } = req.body;
    const info = db.prepare("INSERT INTO Projects (name, description) VALUES (?, ?)").run(name, description || '');
    res.json({ success: true, id: info.lastInsertRowid });
});

app.delete('/api/admin/projects/:id', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });

    const project = db.prepare('SELECT id FROM Projects WHERE id = ?').get(req.params.id);
    if (!project) return res.status(404).json({ error: 'Project not found.' });

    db.prepare('UPDATE Projects SET is_active = 0 WHERE id = ?').run(req.params.id);
    res.json({ success: true });
});

app.post('/api/admin/projects/:id/complete', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
    const project = db.prepare('SELECT id, is_active, is_completed FROM Projects WHERE id = ?').get(req.params.id);
    if (!project) return res.status(404).json({ error: 'Project not found.' });
    if (!project.is_active) return res.status(409).json({ error: 'Restore the archived project before completing it.' });
    if (project.is_completed) return res.status(409).json({ error: 'Project is already completed.' });

    db.prepare('UPDATE Projects SET is_completed = 1 WHERE id = ?').run(project.id);
    res.json({ success: true, is_completed: 1 });
});

app.post('/api/admin/projects/:id/reopen', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
    const project = db.prepare('SELECT id, is_active, is_completed FROM Projects WHERE id = ?').get(req.params.id);
    if (!project) return res.status(404).json({ error: 'Project not found.' });
    if (!project.is_active) return res.status(409).json({ error: 'Restore the archived project before reopening it.' });
    if (!project.is_completed) return res.status(409).json({ error: 'Project is not completed.' });

    db.prepare('UPDATE Projects SET is_completed = 0 WHERE id = ?').run(project.id);
    res.json({ success: true, is_completed: 0 });
});

app.post('/api/admin/projects/:id/restore', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
    const restored = db.prepare('UPDATE Projects SET is_active = 1 WHERE id = ?').run(req.params.id);
    if (!restored.changes) return res.status(404).json({ error: 'Project not found.' });
    res.json({ success: true });
});

app.delete('/api/admin/projects/:id/permanent', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });

    const permanentlyDeleteProject = db.transaction(() => {
        const project = db.prepare('SELECT id FROM Projects WHERE id = ?').get(req.params.id);
        if (!project) return { status: 404, error: 'Project not found.' };

        const entries = db.prepare('SELECT COUNT(*) as total FROM Timesheet_Entries WHERE project_id = ?').get(req.params.id).total;
        if (entries > 0) {
            return { status: 409, error: `This project has ${entries} timesheet entr${entries === 1 ? 'y' : 'ies'} and cannot be permanently deleted. Its history must be preserved.` };
        }

        db.prepare('DELETE FROM Project_Clients WHERE project_id = ?').run(req.params.id);
        db.prepare('DELETE FROM Project_Workers WHERE project_id = ?').run(req.params.id);
        db.prepare('DELETE FROM Projects WHERE id = ?').run(req.params.id);
        return { status: 200 };
    })();

    if (permanentlyDeleteProject.status !== 200) {
        return res.status(permanentlyDeleteProject.status).json({ error: permanentlyDeleteProject.error });
    }
    res.json({ success: true });
});

// Duplicate a Project (Copies project, assigned workers, and assigned clients)
app.post('/api/admin/projects/:id/duplicate', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });
    const oldId = req.params.id;
    const oldProj = db.prepare("SELECT * FROM Projects WHERE id = ? AND is_active = 1").get(oldId);
    if (!oldProj) return res.status(404).json({ error: 'Project not found.' });
    
    // Create new project with "(Copy)"
    const info = db.prepare("INSERT INTO Projects (name, description) VALUES (?, ?)").run(oldProj.name + " (Copy)", oldProj.description);
    const newId = info.lastInsertRowid;
    
    // Copy relationships
    db.prepare(`INSERT INTO Project_Workers (project_id, worker_id) SELECT ?, worker_id FROM Project_Workers WHERE project_id = ?`).run(newId, oldId);
    db.prepare(`INSERT INTO Project_Clients (project_id, client_id) SELECT ?, client_id FROM Project_Clients WHERE project_id = ?`).run(newId, oldId);
    
    res.json({ success: true, id: newId });
});

// Get specific Project's assigned Workers & Clients for editing
app.get('/api/admin/projects/:id/manage', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });
    const project = db.prepare("SELECT * FROM Projects WHERE id = ?").get(req.params.id);
    const workers = db.prepare(`SELECT w.* FROM Workers w JOIN Project_Workers pw ON w.id = pw.worker_id WHERE pw.project_id = ?`).all(req.params.id);
    const clients = db.prepare(`SELECT c.* FROM Clients c JOIN Project_Clients pc ON c.id = pc.client_id WHERE pc.project_id = ?`).all(req.params.id);
    res.json({ project, workers, clients });
});

// Add Worker to Project
app.post('/api/admin/projects/:id/workers', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });
    const projectId = Number(req.params.id);
    const requestedIds = req.body.workerIds === undefined ? [req.body.workerId] : req.body.workerIds;
    if (!Number.isInteger(projectId) || projectId <= 0 || !db.prepare('SELECT id FROM Projects WHERE id = ?').get(projectId)) {
        return res.status(404).json({ error: 'Project not found.' });
    }
    if (!Array.isArray(requestedIds) || !requestedIds.length ||
        requestedIds.some(id => !Number.isInteger(Number(id)) || Number(id) <= 0)) {
        return res.status(400).json({ error: 'Select at least one valid worker.' });
    }
    const workerIds = [...new Set(requestedIds.map(Number))];
    const findWorker = db.prepare('SELECT id FROM Workers WHERE id = ?');
    if (workerIds.some(id => !findWorker.get(id))) {
        return res.status(400).json({ error: 'One or more selected workers do not exist.' });
    }
    const addWorkers = db.transaction(() => {
        let assignedCount = 0;
        for (const workerId of workerIds) {
            const exists = db.prepare('SELECT 1 FROM Project_Workers WHERE project_id = ? AND worker_id = ?')
                .get(projectId, workerId);
            if (!exists) {
                db.prepare('INSERT INTO Project_Workers (project_id, worker_id) VALUES (?, ?)')
                    .run(projectId, workerId);
                assignedCount += 1;
            }
        }
        return assignedCount;
    });
    res.json({ success: true, assignedCount: addWorkers() });
});

// Remove Worker from Project
app.delete('/api/admin/projects/:id/workers/:workerId', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });
    db.prepare("DELETE FROM Project_Workers WHERE project_id = ? AND worker_id = ?").run(req.params.id, req.params.workerId);
    res.json({ success: true });
});

// Add Client to Project
app.post('/api/admin/projects/:id/clients', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });
    const projectId = Number(req.params.id);
    const requestedIds = req.body.clientIds === undefined ? [req.body.clientId] : req.body.clientIds;
    if (!Number.isInteger(projectId) || projectId <= 0 || !db.prepare('SELECT id FROM Projects WHERE id = ?').get(projectId)) {
        return res.status(404).json({ error: 'Project not found.' });
    }
    if (!Array.isArray(requestedIds) || !requestedIds.length ||
        requestedIds.some(id => !Number.isInteger(Number(id)) || Number(id) <= 0)) {
        return res.status(400).json({ error: 'Select at least one valid client.' });
    }
    const clientIds = [...new Set(requestedIds.map(Number))];
    const findClient = db.prepare('SELECT id FROM Clients WHERE id = ?');
    if (clientIds.some(id => !findClient.get(id))) {
        return res.status(400).json({ error: 'One or more selected clients do not exist.' });
    }
    const addClients = db.transaction(() => {
        let assignedCount = 0;
        for (const clientId of clientIds) {
            const exists = db.prepare('SELECT 1 FROM Project_Clients WHERE project_id = ? AND client_id = ?')
                .get(projectId, clientId);
            if (!exists) {
                db.prepare('INSERT INTO Project_Clients (project_id, client_id) VALUES (?, ?)')
                    .run(projectId, clientId);
                assignedCount += 1;
            }
        }
        return assignedCount;
    });
    res.json({ success: true, assignedCount: addClients() });
});

// Remove Client from Project
app.delete('/api/admin/projects/:id/clients/:clientId', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });
    db.prepare("DELETE FROM Project_Clients WHERE project_id = ? AND client_id = ?").run(req.params.id, req.params.clientId);
    res.json({ success: true });
});

// Create a new Client globally
app.post('/api/admin/clients', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });
    const name = String(req.body.name || '').trim();
    const projectId = Number(req.body.projectId);
    if (!name) return res.status(400).json({ error: 'Client name is required.' });
    if (!Number.isInteger(projectId) || !db.prepare('SELECT id FROM Projects WHERE id = ? AND is_active = 1').get(projectId)) {
        return res.status(400).json({ error: 'Select an active project for this client.' });
    }
    if (db.prepare('SELECT id FROM Clients WHERE name = ? COLLATE NOCASE').get(name)) {
        return res.status(409).json({ error: 'A client with that name already exists.' });
    }
    const createClient = db.transaction(() => {
        const info = db.prepare('INSERT INTO Clients (name) VALUES (?)').run(name);
        db.prepare('INSERT INTO Project_Clients (project_id, client_id) VALUES (?, ?)').run(projectId, info.lastInsertRowid);
        return info.lastInsertRowid;
    });
    res.status(201).json({ success: true, id: createClient(), projectId });
});

app.post('/api/admin/clients/bulk', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
    if (typeof req.body.names !== 'string') {
        return res.status(400).json({ error: 'Paste one or more client names.' });
    }

    const names = req.body.names.split(/[\r\n\t;]+/).map(name => name.trim()).filter(Boolean);
    const uniqueNames = [];
    const seenNames = new Set();
    const duplicateInputNames = [];
    for (const name of names) {
        const key = name.toLocaleLowerCase();
        if (seenNames.has(key)) {
            duplicateInputNames.push(name);
            continue;
        }
        uniqueNames.push(name);
        seenNames.add(key);
    }
    if (!uniqueNames.length) return res.status(400).json({ error: 'Paste one or more client names.' });
    if (uniqueNames.length > 500) return res.status(400).json({ error: 'Create no more than 500 clients at a time.' });
    if (uniqueNames.some(name => name.length > 120)) {
        return res.status(400).json({ error: 'Each client name must be 120 characters or fewer.' });
    }

    const projectId = Number(req.body.projectId);
    if (!Number.isInteger(projectId) || !db.prepare('SELECT id FROM Projects WHERE id = ? AND is_active = 1').get(projectId)) {
        return res.status(400).json({ error: 'Select an active project for these clients.' });
    }

    const createClients = db.transaction(() => {
        const createdNames = [];
        const assignedExistingNames = [];
        const alreadyAssignedNames = [];
        const findClient = db.prepare('SELECT id FROM Clients WHERE name = ? COLLATE NOCASE');
        const findAssignment = db.prepare('SELECT 1 FROM Project_Clients WHERE project_id = ? AND client_id = ?');
        const insertClient = db.prepare('INSERT INTO Clients (name) VALUES (?)');
        const assignClient = db.prepare('INSERT INTO Project_Clients (project_id, client_id) VALUES (?, ?)');
        for (const name of uniqueNames) {
            const existing = findClient.get(name);
            if (existing) {
                if (findAssignment.get(projectId, existing.id)) {
                    alreadyAssignedNames.push(name);
                    continue;
                }
                assignClient.run(projectId, existing.id);
                assignedExistingNames.push(name);
                continue;
            }
            const client = insertClient.run(name);
            assignClient.run(projectId, client.lastInsertRowid);
            createdNames.push(name);
        }
        return { createdNames, assignedExistingNames, alreadyAssignedNames };
    }).immediate();

    res.status(createClients.createdNames.length || createClients.assignedExistingNames.length ? 201 : 200).json({
        success: true,
        projectId,
        createdNames: createClients.createdNames,
        assignedExistingNames: createClients.assignedExistingNames,
        alreadyAssignedNames: createClients.alreadyAssignedNames,
        duplicateInputNames,
        skippedNames: createClients.alreadyAssignedNames
    });
});

app.post('/api/admin/workers', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });

    const name = String(req.body.name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = req.body.password;
    if (!name || !email || typeof password !== 'string') {
        return res.status(400).json({ error: 'Name, email, and initial password are required.' });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return res.status(400).json({ error: 'Enter a valid email address.' });
    }
    if (password.length < 8) {
        return res.status(400).json({ error: 'Initial password must be at least 8 characters.' });
    }
    if (db.prepare('SELECT id FROM Users WHERE email = ? COLLATE NOCASE').get(email)) {
        return res.status(409).json({ error: 'An account with that email already exists.' });
    }

    const createWorker = db.transaction(() => {
        const user = db.prepare("INSERT INTO Users (email, password, role) VALUES (?, ?, 'worker')")
            .run(email, bcrypt.hashSync(password, 10));
        const worker = db.prepare('INSERT INTO Workers (user_id, name) VALUES (?, ?)')
            .run(user.lastInsertRowid, name);
        return worker.lastInsertRowid;
    });

    const workerId = createWorker();
    res.status(201).json({ success: true, id: workerId, name, email });
});

// --- REGISTRATION ROUTE ---
app.post('/api/register', (req, res) => {
    const name = String(req.body.name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = req.body.password;
    if (!name || !email || typeof password !== 'string') {
        return res.status(400).json({ error: 'Name, email, and password are required.' });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return res.status(400).json({ error: 'Enter a valid email address.' });
    }
    if (password.length < 8) {
        return res.status(400).json({ error: 'Password must be at least 8 characters.' });
    }
    if (db.prepare('SELECT id FROM Users WHERE email = ? COLLATE NOCASE').get(email)) {
        return res.status(409).json({ error: 'Email already in use.' });
    }

    const createWorker = db.transaction(() => {
        const user = db.prepare("INSERT INTO Users (email, password, role) VALUES (?, ?, 'worker')")
            .run(email, bcrypt.hashSync(password, 10));
        db.prepare('INSERT INTO Workers (user_id, name) VALUES (?, ?)').run(user.lastInsertRowid, name);
    });
    createWorker();

    res.status(201).json({ success: true });
});

// --- ADMIN WORKERS DIRECTORY ROUTE ---
app.get('/api/admin/workers_directory', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });

    const { start, end } = req.query;
    const hasDateRange = Boolean(start || end);
    if (hasDateRange && (!isValidDateOnly(start) || !isValidDateOnly(end) || start > end)) {
        return res.status(400).json({ error: 'A valid start and end date are required.' });
    }
    const dateFilter = hasDateRange ? 'AND t.date_worked BETWEEN ? AND ?' : '';
    const dateParams = hasDateRange ? [start, end] : [];

    const workers = db.prepare(`
        SELECT w.id, w.name, u.email,
               (SELECT COUNT(DISTINCT pw.project_id) FROM Project_Workers pw WHERE pw.worker_id = w.id) as projects_assigned,
               (SELECT COUNT(DISTINCT t.project_id) FROM Timesheet_Entries t WHERE t.worker_id = w.id AND t.status != 'Fired' ${dateFilter}) as projects_worked,
               (SELECT COUNT(DISTINCT t.date_worked) FROM Timesheet_Entries t WHERE t.worker_id = w.id AND t.status != 'Fired' ${dateFilter}) as active_days,
               (SELECT COALESCE(SUM(t.hours_worked), 0) FROM Timesheet_Entries t WHERE t.worker_id = w.id AND t.status != 'Fired' ${dateFilter}) as total_hours
        FROM Workers w
        JOIN Users u ON w.user_id = u.id
        ORDER BY w.name COLLATE NOCASE
    `).all(...dateParams, ...dateParams, ...dateParams);

    res.json(workers);
});

// Worker: Fetch Custom Date Range Report
app.get('/api/worker/report', authenticate, (req, res) => {
    if (req.user.role !== 'worker') return res.status(403).json({ error: "Forbidden" });
    const { start, end } = req.query;
    const isValidDate = value => {
        if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
        const parsed = new Date(`${value}T00:00:00.000Z`);
        return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
    };
    if (!isValidDate(start) || !isValidDate(end) || start > end) {
        return res.status(400).json({ error: 'Select a valid start and end date, with the start date on or before the end date.' });
    }
    
    const entries = db.prepare(`
        SELECT t.id, t.date_worked, p.name as project_name, c.name as client_name, t.hours_worked, t.status
        FROM Timesheet_Entries t
        JOIN Projects p ON t.project_id = p.id
        JOIN Clients c ON t.client_id = c.id
        WHERE t.worker_id = ? AND t.date_worked BETWEEN ? AND ?
        ORDER BY t.date_worked ASC, c.name ASC
    `).all(req.user.workerId, start, end);
    
    res.json(entries);
});

// Worker: Flag a specific timesheet entry as "Fired"
app.post('/api/worker/timesheets/:id/fire', authenticate, (req, res) => {
    if (req.user.role !== 'worker') return res.status(403).json({ error: "Forbidden" });
    
    // Security: Ensure this timesheet actually belongs to this specific worker
    const entry = db.prepare("SELECT * FROM Timesheet_Entries WHERE id = ? AND worker_id = ?").get(req.params.id, req.user.workerId);
    if (!entry) return res.status(404).json({ error: "Record not found" });
    
    db.prepare("UPDATE Timesheet_Entries SET status = 'Fired' WHERE id = ?").run(req.params.id);
    res.json({ success: true });
});

// ==========================================
// NEW ADMIN ROUTES (DATE REPORTS, PROFILES, FIRES)
// ==========================================

// 1. Admin Date Range Report
app.get('/api/admin/reports/date', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });
    const { start, end } = req.query;
    if (!start || !end || !/^\d{4}-\d{2}-\d{2}$/.test(start) || !/^\d{4}-\d{2}-\d{2}$/.test(end) || start > end) {
        return res.status(400).json({ error: "A valid start and end date are required." });
    }
    
    // Global summary for this period (Excluding Fired time)
    const summary = db.prepare(`
        SELECT COALESCE(SUM(hours_worked), 0) as total_hours 
        FROM Timesheet_Entries 
        WHERE date_worked >= ? AND date_worked <= ? AND status != 'Fired'
    `).get(start, end);

    // Worker breakdown for this period (Excluding Fired time)
    const workers = db.prepare(`
        SELECT w.id, w.name, 
               COUNT(DISTINCT t.project_id) as projects_count,
               COUNT(DISTINCT t.client_id) as clients_count,
               COALESCE(SUM(t.hours_worked), 0) as total_hours
        FROM Workers w
        JOIN Timesheet_Entries t ON w.id = t.worker_id
        WHERE t.date_worked >= ? AND t.date_worked <= ? AND t.status != 'Fired'
        GROUP BY w.id
        ORDER BY total_hours DESC
    `).all(start, end);

    const entries = db.prepare(`
        SELECT t.id, w.name as worker_name, p.name as project_name, c.name as client_name,
               t.date_worked, t.hours_worked, t.status
        FROM Timesheet_Entries t
        JOIN Workers w ON w.id = t.worker_id
        JOIN Projects p ON p.id = t.project_id
        JOIN Clients c ON c.id = t.client_id
        WHERE t.date_worked >= ? AND t.date_worked <= ?
        ORDER BY t.date_worked ASC, w.name ASC, t.id ASC
    `).all(start, end);

    res.json({ summary, workers, entries });
});

// 2. Full Worker Profile Drilldown
app.get('/api/admin/workers/:id/profile', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });
    const workerId = req.params.id;
    const { start, end } = req.query;
    if (!isValidDateOnly(start) || !isValidDateOnly(end) || start > end) {
        return res.status(400).json({ error: 'A valid start and end date are required.' });
    }

    const worker = db.prepare("SELECT w.*, u.email FROM Workers w JOIN Users u ON w.user_id = u.id WHERE w.id = ?").get(workerId);
    if (!worker) return res.status(404).json({ error: 'Worker not found.' });
    
    // All-time valid hours
    const allTime = db.prepare("SELECT COALESCE(SUM(hours_worked), 0) as total FROM Timesheet_Entries WHERE worker_id = ? AND status != 'Fired'").get(workerId);

    const periodStats = db.prepare(`
        SELECT COALESCE(SUM(hours_worked), 0) as total,
               COUNT(DISTINCT CASE WHEN strftime('%w', date_worked) BETWEEN '1' AND '5' THEN date_worked END) as active_days
        FROM Timesheet_Entries
        WHERE worker_id = ? AND date_worked BETWEEN ? AND ? AND status != 'Fired'
    `).get(workerId, start, end);
    const workingDays = countWeekdaysInclusive(start, end);
    const missedDays = Math.max(0, workingDays - periodStats.active_days);

    // Current Assignments
    const assignedProjects = db.prepare(`SELECT p.name FROM Projects p JOIN Project_Workers pw ON p.id = pw.project_id WHERE pw.worker_id = ? AND p.is_active = 1`).all(workerId);

    const history = db.prepare(`
        SELECT t.id, t.date_worked, t.submitted_at, p.name as project_name, c.name as client_name,
               t.hours_worked, t.status, t.rejection_reason
        FROM Timesheet_Entries t 
        JOIN Projects p ON t.project_id = p.id 
        JOIN Clients c ON t.client_id = c.id 
        WHERE t.worker_id = ? AND t.date_worked BETWEEN ? AND ?
        ORDER BY t.date_worked DESC, t.submitted_at DESC
    `).all(workerId, start, end);

    res.json({
        worker,
        allTime: allTime.total,
        periodTotal: periodStats.total,
        activeDays: periodStats.active_days,
        missedDays,
        workingDays,
        assignedProjects,
        history
    });
});

// 3. Global Client Firing (Admin Override)
app.post('/api/admin/clients/:id/fire', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });
    const clientId = req.params.id;

    // Keep the historical project assignment intact so the client remains visible in project details,
    // but mark all existing timesheet entries as fired to preserve the global firing behavior.
    db.prepare("UPDATE Timesheet_Entries SET status = 'Fired' WHERE client_id = ?").run(clientId);

    res.json({ success: true, clientStatus: 'Fired' });
});

// 4. Global Client Restore (Safety Net)
app.post('/api/admin/clients/:id/restore', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });
    // Restore timesheets to 'Submitted' so admin can review them again
    db.prepare("UPDATE Timesheet_Entries SET status = 'Submitted' WHERE client_id = ? AND status = 'Fired'").run(req.params.id);
    res.json({ success: true });
});

// 5. Restore Individual Timesheet (Safety Net for Worker mistakes)
app.post('/api/admin/timesheets/:id/restore', authenticate, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Forbidden" });
    db.prepare("UPDATE Timesheet_Entries SET status = 'Submitted' WHERE id = ?").run(req.params.id);
    res.json({ success: true });
});

if (require.main === module && process.argv[2] === '--bootstrap-admin') {
    const email = String(process.env.ADMIN_EMAIL || '').trim().toLowerCase();
    const password = process.env.ADMIN_PASSWORD;
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || typeof password !== 'string' || password.length < 12) {
        console.error('Set ADMIN_EMAIL and ADMIN_PASSWORD (at least 12 characters) before bootstrapping.');
        db.close();
        process.exitCode = 1;
    } else if (db.prepare("SELECT 1 FROM Users WHERE role = 'admin' LIMIT 1").get()) {
        console.error('An administrator already exists; bootstrap refused.');
        db.close();
        process.exitCode = 1;
    } else {
        db.prepare("INSERT INTO Users (email, password, role) VALUES (?, ?, 'admin')")
            .run(email, bcrypt.hashSync(password, 10));
        console.log('Initial administrator created.');
        db.close();
    }
} else if (require.main === module) {
    const port = Number(process.env.PORT || 3000);
    app.listen(port, () => console.log(`Server running on port ${port}`));
}

module.exports = { app, db, authenticate, consumeResetLimit, getCsrfToken };
