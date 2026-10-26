const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const Database = require('better-sqlite3');
const jwt = require('jsonwebtoken');

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'timesheet-auth-'));
process.env.DB_PATH = path.join(tmpDir, 'test.db');
process.env.JWT_SECRET = 'test-only-secret-that-is-long-enough-to-use-32-bytes';
process.env.APP_BASE_URL = 'http://localhost:3000';
process.env.SMTP_HOST = '127.0.0.1';
process.env.SMTP_USER = 'smtp-test-user';
process.env.SMTP_PASSWORD = 'smtp-test-password';
process.env.SMTP_FROM = 'timesheet@example.test';

let smtpMessage = '';
let smtpServer;
let smtpPort;
let appServer;
let database;
let baseUrl;
let api;
let workerCookie;
let workerCsrfToken;
let resetToken;

function readSessionCookies(response) {
    const setCookies = typeof response.headers.getSetCookie === 'function'
        ? response.headers.getSetCookie()
        : response.headers.get('set-cookie').split(/, (?=[^;,]+=)/);
    const cookies = setCookies.map(cookie => cookie.split(';')[0]);
    return {
        cookie: cookies.join('; '),
        csrfToken: cookies.find(cookie => cookie.startsWith('csrfToken='))?.slice('csrfToken='.length)
    };
}

function smtpReply(socket, message) {
    socket.write(`${message}\r\n`);
}

async function waitForMail() {
    const until = Date.now() + 5000;
    while (!smtpMessage && Date.now() < until) {
        await new Promise(resolve => setTimeout(resolve, 20));
    }
    assert.ok(smtpMessage, 'SMTP test server should receive the reset email');
}

test.before(async () => {
    const fixtureDb = new Database(process.env.DB_PATH);
    fixtureDb.exec(`
        CREATE TABLE Users (id INTEGER PRIMARY KEY, email TEXT, password TEXT, role TEXT);
        CREATE TABLE Workers (id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT);
        CREATE TABLE Projects (id INTEGER PRIMARY KEY, name TEXT, description TEXT);
        CREATE TABLE Clients (id INTEGER PRIMARY KEY, name TEXT);
        CREATE TABLE Project_Clients (project_id INTEGER, client_id INTEGER);
        CREATE TABLE Project_Workers (project_id INTEGER, worker_id INTEGER);
        CREATE TABLE Timesheet_Entries (
            id INTEGER PRIMARY KEY, worker_id INTEGER, project_id INTEGER, client_id INTEGER,
            date_worked TEXT, hours_worked REAL, status TEXT, submitted_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        INSERT INTO Users VALUES (1, 'one@example.test', 'old-one-password', 'worker');
        INSERT INTO Users VALUES (2, 'two@example.test', 'old-two-password', 'worker');
        INSERT INTO Users VALUES (3, 'admin@example.test', 'old-admin-password', 'admin');
        INSERT INTO Workers VALUES (11, 1, 'Worker One');
        INSERT INTO Workers VALUES (22, 2, 'Worker Two');
        INSERT INTO Projects VALUES (101, 'One project', '');
        INSERT INTO Projects VALUES (202, 'Two project', '');
        INSERT INTO Clients VALUES (301, 'One client');
        INSERT INTO Clients VALUES (302, 'Two client');
        INSERT INTO Project_Workers VALUES (101, 11);
        INSERT INTO Project_Workers VALUES (202, 22);
        INSERT INTO Project_Clients VALUES (101, 301);
        INSERT INTO Project_Clients VALUES (202, 302);
        INSERT INTO Timesheet_Entries VALUES (401, 11, 101, 301, '2026-01-01', 2, 'Approved', CURRENT_TIMESTAMP);
        INSERT INTO Timesheet_Entries VALUES (402, 22, 202, 302, '2026-01-01', 7, 'Approved', CURRENT_TIMESTAMP);
    `);
    fixtureDb.close();

    smtpServer = net.createServer(socket => {
        let dataMode = false;
        let authStep = 0;
        let pending = '';
        smtpReply(socket, '220 test SMTP ready');
        socket.on('data', chunk => {
            pending += chunk.toString();
            let end;
            while ((end = pending.indexOf('\n')) !== -1) {
                const line = pending.slice(0, end).replace(/\r$/, '');
                pending = pending.slice(end + 1);
                if (dataMode) {
                    if (line === '.') {
                        dataMode = false;
                        smtpReply(socket, '250 message accepted');
                    } else {
                        smtpMessage += `${line}\n`;
                    }
                } else if (/^EHLO/i.test(line) || /^HELO/i.test(line)) {
                    socket.write('250-test\r\n250 AUTH LOGIN\r\n');
                } else if (/^AUTH LOGIN/i.test(line)) {
                    authStep = 1;
                    smtpReply(socket, '334 VXNlcm5hbWU6');
                } else if (authStep === 1 || authStep === 2) {
                    authStep += 1;
                    smtpReply(socket, authStep === 2 ? '334 UGFzc3dvcmQ6' : '235 authenticated');
                } else if (/^MAIL FROM/i.test(line) || /^RCPT TO/i.test(line)) {
                    smtpReply(socket, '250 ok');
                } else if (/^DATA/i.test(line)) {
                    dataMode = true;
                    smtpReply(socket, '354 end with dot');
                } else if (/^QUIT/i.test(line)) {
                    smtpReply(socket, '221 goodbye');
                    socket.end();
                } else {
                    smtpReply(socket, '250 ok');
                }
            }
        });
    });
    await new Promise(resolve => smtpServer.listen(0, '127.0.0.1', resolve));
    smtpPort = smtpServer.address().port;
    process.env.SMTP_PORT = String(smtpPort);

    const serverModule = require('../server');
    const app = serverModule.app;
    database = serverModule.db;
    appServer = app.listen(0, '127.0.0.1');
    await new Promise(resolve => appServer.once('listening', resolve));
    baseUrl = `http://127.0.0.1:${appServer.address().port}`;
    api = async (url, options = {}) => fetch(`${baseUrl}${url}`, options);
});

test.after(async () => {
    if (appServer) await new Promise(resolve => appServer.close(resolve));
    if (smtpServer) await new Promise(resolve => smtpServer.close(resolve));
    if (database && database.open) database.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('worker password reset is emailed, hashed, expiring, and single-use', async () => {
    const known = await api('/api/password/forgot', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'one@example.test' })
    });
    const unknown = await api('/api/password/forgot', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'nobody@example.test' })
    });
    assert.equal(known.status, 200);
    assert.deepEqual(await known.json(), await unknown.json());
    await waitForMail();
    const decodedMime = smtpMessage.replace(/=\n/g, '').replace(/=3D/gi, '=');
    resetToken = decodedMime.match(/resetToken=([a-f0-9]{64})/i)?.[1];
    assert.ok(resetToken, `reset link should contain a random token; SMTP received: ${smtpMessage}`);
    const storedToken = database.prepare('SELECT token_hash, expires_at FROM Password_Reset_Tokens WHERE user_id = 1').get();
    assert.notEqual(storedToken.token_hash, resetToken);
    assert.ok(storedToken.expires_at > Date.now());

    const reset = await api('/api/password/reset', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: resetToken, password: 'new-worker-password' })
    });
    assert.equal(reset.status, 200);
    const reused = await api('/api/password/reset', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: resetToken, password: 'another-password' })
    });
    assert.equal(reused.status, 400);

    smtpMessage = '';
    await api('/api/password/forgot', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'one@example.test' })
    });
    await waitForMail();
    const expiredToken = smtpMessage.replace(/=\n/g, '').replace(/=3D/gi, '=')
        .match(/resetToken=([a-f0-9]{64})/i)?.[1];
    assert.ok(expiredToken);
    database.prepare('UPDATE Password_Reset_Tokens SET expires_at = 0 WHERE token_hash = ?')
        .run(require('node:crypto').createHash('sha256').update(expiredToken).digest('hex'));
    const expired = await api('/api/password/reset', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: expiredToken, password: 'expired-password' })
    });
    assert.equal(expired.status, 400);

    const oldLogin = await api('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'one@example.test', password: 'old-one-password' })
    });
    assert.equal(oldLogin.status, 401);
    const login = await api('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'one@example.test', password: 'new-worker-password' })
    });
    assert.equal(login.status, 200);
    ({ cookie: workerCookie, csrfToken: workerCsrfToken } = readSessionCookies(login));
    assert.ok(workerCsrfToken);
});

test('worker identity is resolved from its user record, not supplied worker IDs', async () => {
    const forged = jwt.sign({ id: 1, authVersion: 1, workerId: 22 }, process.env.JWT_SECRET);
    const dashboard = await api('/api/worker/dashboard', {
        headers: { Cookie: `token=${forged}` }
    });
    assert.equal(dashboard.status, 200);
    const data = await dashboard.json();
    assert.equal(data.stats.totalHours, 2);

    const otherProjectClients = await api('/api/projects/202/clients', {
        headers: { Cookie: workerCookie }
    });
    assert.equal(otherProjectClients.status, 403);

    const missingCsrf = await api('/api/worker/timesheets/402', {
        method: 'DELETE',
        headers: { Cookie: workerCookie }
    });
    assert.equal(missingCsrf.status, 403);

    const invalidCsrf = await api('/api/worker/timesheets/402', {
        method: 'DELETE',
        headers: { Cookie: workerCookie, 'X-CSRF-Token': 'invalid-token' }
    });
    assert.equal(invalidCsrf.status, 403);

    const otherWorkersEntry = await api('/api/worker/timesheets/402', {
        method: 'DELETE',
        headers: { Cookie: workerCookie, 'X-CSRF-Token': workerCsrfToken }
    });
    assert.equal(otherWorkersEntry.status, 404);

    const workerAdminData = await api('/api/admin/workers_directory', {
        headers: { Cookie: workerCookie }
    });
    assert.equal(workerAdminData.status, 403);

    const adminLogin = await api('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'admin@example.test', password: 'old-admin-password' })
    });
    assert.equal(adminLogin.status, 200);
    const { cookie: adminCookie } = readSessionCookies(adminLogin);
    const adminWorkers = await api('/api/admin/workers_directory', {
        headers: { Cookie: adminCookie }
    });
    assert.equal(adminWorkers.status, 200);
});

test('worker profile breakdown can be filtered to an inclusive date range', async () => {
    const inserted = database.prepare(`
        INSERT INTO Timesheet_Entries (worker_id, project_id, client_id, date_worked, hours_worked, status)
        VALUES (11, 101, 301, '2026-02-03', 3, 'Submitted')
    `).run();
    const firedEntry = database.prepare(`
        INSERT INTO Timesheet_Entries (worker_id, project_id, client_id, date_worked, hours_worked, status)
        VALUES (11, 101, 301, '2026-02-04', 1.5, 'Fired')
    `).run();

    const allTimeResponse = await api('/api/worker/breakdown', {
        headers: { Cookie: workerCookie }
    });
    assert.equal(allTimeResponse.status, 200);
    const allTimeData = await allTimeResponse.json();
    assert.equal(allTimeData.projectBreakdown.find(row => row.project_name === 'One project').hours, 5);

    const rangeResponse = await api('/api/worker/breakdown?start=2026-02-01&end=2026-02-28', {
        headers: { Cookie: workerCookie }
    });
    assert.equal(rangeResponse.status, 200);
    const rangeData = await rangeResponse.json();
    assert.equal(rangeData.start, '2026-02-01');
    assert.equal(rangeData.end, '2026-02-28');
    assert.equal(rangeData.workingDays, 20);
    assert.deepEqual(rangeData.projectBreakdown, [{
        project_id: 101,
        project_name: 'One project',
        hours: 3,
        fired_hours: 1.5,
        clients: 1,
        days_worked: 1,
        missed_days: 19
    }]);
    assert.deepEqual(rangeData.clientBreakdown, [{
        client_id: 301,
        project_id: 101,
        client_name: 'One client',
        project_name: 'One project',
        hours: 3,
        fired_hours: 1.5,
        days: 1,
        days_worked: 1,
        missed_days: 19
    }]);

    const invalidRange = await api('/api/worker/breakdown?start=2026-02-30&end=2026-03-01', {
        headers: { Cookie: workerCookie }
    });
    assert.equal(invalidRange.status, 400);
    database.prepare('DELETE FROM Timesheet_Entries WHERE id = ?').run(inserted.lastInsertRowid);
    database.prepare('DELETE FROM Timesheet_Entries WHERE id = ?').run(firedEntry.lastInsertRowid);
});

test('cross-site API writes are rejected before reaching routes', async () => {
    const response = await api('/api/login', {
        method: 'POST',
        headers: {
            Origin: 'https://attacker.example',
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({ email: 'one@example.test', password: 'new-worker-password' })
    });
    assert.equal(response.status, 403);
});

test('removed clients no longer appear in project assignments', async () => {
    const login = await api('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'admin@example.test', password: 'old-admin-password' })
    });
    assert.equal(login.status, 200);
    const { cookie, csrfToken } = readSessionCookies(login);

    const beforeResponse = await api('/api/admin/clients/assignments', {
        headers: { Cookie: cookie }
    });
    assert.equal(beforeResponse.status, 200);
    const before = await beforeResponse.json();
    assert.ok(before.some(assignment => assignment.client_id === 302 && assignment.project_id === 202));

    const removeResponse = await api('/api/admin/clients/302/projects/202', {
        method: 'DELETE',
        headers: { Cookie: cookie, 'X-CSRF-Token': csrfToken }
    });
    assert.equal(removeResponse.status, 200);

    const afterResponse = await api('/api/admin/clients/assignments', {
        headers: { Cookie: cookie }
    });
    const after = await afterResponse.json();
    assert.equal(after.some(assignment => assignment.client_id === 302), false);
});

test('fired clients remain assigned but are hidden from active selection', async () => {
    const login = await api('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'admin@example.test', password: 'old-admin-password' })
    });
    assert.equal(login.status, 200);
    const { cookie, csrfToken } = readSessionCookies(login);
    const writeHeaders = {
        Cookie: cookie,
        'X-CSRF-Token': csrfToken,
        'Content-Type': 'application/json'
    };

    const fire = await api('/api/admin/clients/301/fire', {
        method: 'POST',
        headers: writeHeaders
    });
    assert.equal(fire.status, 200);
    const adminProjectClients = await api('/api/projects/101/clients', {
        headers: { Cookie: cookie }
    });
    assert.equal(adminProjectClients.status, 200);
    assert.equal((await adminProjectClients.json()).some(client => client.id === 301), true);
    const assignments = await api('/api/admin/clients/assignments', {
        headers: { Cookie: cookie }
    });
    assert.equal(assignments.status, 200);
    const firedAssignment = (await assignments.json()).find(row => row.client_id === 301 && row.project_id === 101);
    assert.ok(firedAssignment);
    assert.equal(firedAssignment.client_status, 'Fired');
    assert.equal(database.prepare('SELECT COUNT(*) AS total FROM Project_Clients WHERE client_id = 301').get().total, 1);

    const workerLogin = await api('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'one@example.test', password: 'new-worker-password' })
    });
    assert.equal(workerLogin.status, 200);
    const { cookie: workerCookie, csrfToken: workerCsrfToken } = readSessionCookies(workerLogin);
    const clients = await api('/api/projects/101/clients', {
        headers: { Cookie: workerCookie }
    });
    assert.equal(clients.status, 200);
    assert.equal((await clients.json()).some(client => client.id === 301), false);
});

test('admin can complete and reopen a project, and workers cannot add or edit time while it is complete', async () => {
    database.prepare('INSERT OR IGNORE INTO Project_Clients (project_id, client_id) VALUES (202, 302)').run();
    const adminLogin = await api('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'admin@example.test', password: 'old-admin-password' })
    });
    assert.equal(adminLogin.status, 200);
    const { cookie: adminCookie, csrfToken } = readSessionCookies(adminLogin);
    const complete = await api('/api/admin/projects/202/complete', {
        method: 'POST',
        headers: { Cookie: adminCookie, 'X-CSRF-Token': csrfToken }
    });
    assert.equal(complete.status, 200);
    assert.equal((await complete.json()).is_completed, 1);
    const activeProjects = await api('/api/admin/dashboard?view=active', { headers: { Cookie: adminCookie } });
    assert.equal(activeProjects.status, 200);
    assert.equal((await activeProjects.json()).projects.some(project => project.id === 202), false);
    const completedProjects = await api('/api/admin/dashboard?view=completed', { headers: { Cookie: adminCookie } });
    assert.equal(completedProjects.status, 200);
    assert.equal((await completedProjects.json()).projects.some(project => project.id === 202), true);
    const archivedProjects = await api('/api/admin/dashboard?view=archived', { headers: { Cookie: adminCookie } });
    assert.equal(archivedProjects.status, 200);
    assert.equal((await archivedProjects.json()).projects.some(project => project.id === 202), false);
    const adminClients = await api('/api/projects/202/clients', { headers: { Cookie: adminCookie } });
    assert.equal(adminClients.status, 200);
    assert.equal((await adminClients.json()).some(client => client.id === 302), true);

    const workerLogin = await api('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'two@example.test', password: 'old-two-password' })
    });
    assert.equal(workerLogin.status, 200);
    const { cookie: workerCookie, csrfToken: workerCsrfToken } = readSessionCookies(workerLogin);
    const dashboard = await api('/api/worker/dashboard', { headers: { Cookie: workerCookie } });
    assert.equal(dashboard.status, 200);
    const dashboardData = await dashboard.json();
    assert.equal(dashboardData.projects.some(project => project.id === 202), false);
    assert.equal(dashboardData.completedProjects.some(project => project.id === 202), true);

    const clients = await api('/api/projects/202/clients', { headers: { Cookie: workerCookie } });
    assert.equal(clients.status, 409);
    const createEntry = await api('/api/timesheets', {
        method: 'POST',
        headers: { Cookie: workerCookie, 'X-CSRF-Token': workerCsrfToken, 'Content-Type': 'application/json' },
        body: JSON.stringify({ projectId: 202, clientId: 302, date: '2026-01-02', hours: 1 })
    });
    assert.equal(createEntry.status, 409);
    assert.match((await createEntry.json()).error, /completed/i);
    const editEntry = await api('/api/worker/timesheets/402', {
        method: 'PUT',
        headers: { Cookie: workerCookie, 'X-CSRF-Token': workerCsrfToken, 'Content-Type': 'application/json' },
        body: JSON.stringify({ projectId: 202, clientId: 302, date: '2026-01-01', hours: 7 })
    });
    assert.equal(editEntry.status, 409);
    assert.match((await editEntry.json()).error, /completed/i);

    const reopen = await api('/api/admin/projects/202/reopen', {
        method: 'POST',
        headers: { Cookie: adminCookie, 'X-CSRF-Token': csrfToken }
    });
    assert.equal(reopen.status, 200);
    const reopenedDashboard = await api('/api/worker/dashboard', { headers: { Cookie: workerCookie } });
    const reopenedData = await reopenedDashboard.json();
    assert.equal(reopenedData.projects.some(project => project.id === 202), true);
    assert.equal(reopenedData.completedProjects.some(project => project.id === 202), false);
    const reopenedProjectViews = await api('/api/admin/dashboard?view=completed', { headers: { Cookie: adminCookie } });
    assert.equal((await reopenedProjectViews.json()).projects.some(project => project.id === 202), false);
    database.prepare('DELETE FROM Project_Clients WHERE project_id = 202 AND client_id = 302').run();
});

test('admin can permanently delete projects without timesheet history and history prevents deletion', async () => {
    const login = await api('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'admin@example.test', password: 'old-admin-password' })
    });
    assert.equal(login.status, 200);
    const { cookie, csrfToken } = readSessionCookies(login);
    const projectId = Number(database.prepare(
        'INSERT INTO Projects (name, description, is_active) VALUES (?, ?, 0)'
    ).run('Empty archived project', '').lastInsertRowid);
    database.prepare('INSERT INTO Project_Clients (project_id, client_id) VALUES (?, ?)').run(projectId, 301);
    database.prepare('INSERT INTO Project_Workers (project_id, worker_id) VALUES (?, ?)').run(projectId, 11);

    const rejectedWithoutCsrf = await api(`/api/admin/projects/${projectId}/permanent`, {
        method: 'DELETE',
        headers: { Cookie: cookie }
    });
    assert.equal(rejectedWithoutCsrf.status, 403);

    const deletion = await api(`/api/admin/projects/${projectId}/permanent`, {
        method: 'DELETE',
        headers: { Cookie: cookie, 'X-CSRF-Token': csrfToken }
    });
    assert.equal(deletion.status, 200);
    assert.equal((await deletion.json()).success, true);
    assert.equal(database.prepare('SELECT COUNT(*) AS total FROM Projects WHERE id = ?').get(projectId).total, 0);
    assert.equal(database.prepare('SELECT COUNT(*) AS total FROM Project_Clients WHERE project_id = ?').get(projectId).total, 0);
    assert.equal(database.prepare('SELECT COUNT(*) AS total FROM Project_Workers WHERE project_id = ?').get(projectId).total, 0);

    const activeProjectId = Number(database.prepare(
        'INSERT INTO Projects (name, description, is_active) VALUES (?, ?, 1)'
    ).run('Empty active project', '').lastInsertRowid);
    const activeDeletion = await api(`/api/admin/projects/${activeProjectId}/permanent`, {
        method: 'DELETE',
        headers: { Cookie: cookie, 'X-CSRF-Token': csrfToken }
    });
    assert.equal(activeDeletion.status, 200);
    assert.equal(database.prepare('SELECT COUNT(*) AS total FROM Projects WHERE id = ?').get(activeProjectId).total, 0);

    const historicalProjectId = Number(database.prepare(
        'INSERT INTO Projects (name, description, is_active) VALUES (?, ?, 0)'
    ).run('Archived project with history', '').lastInsertRowid);
    database.prepare(`
        INSERT INTO Timesheet_Entries (worker_id, project_id, client_id, date_worked, hours_worked, status)
        VALUES (11, ?, 301, '2026-01-03', 1, 'Submitted')
    `).run(historicalProjectId);
    const preserved = await api(`/api/admin/projects/${historicalProjectId}/permanent`, {
        method: 'DELETE',
        headers: { Cookie: cookie, 'X-CSRF-Token': csrfToken }
    });
    assert.equal(preserved.status, 409);
    assert.equal(database.prepare('SELECT COUNT(*) AS total FROM Projects WHERE id = ?').get(historicalProjectId).total, 1);
    assert.match((await preserved.json()).error, /history must be preserved/i);
});

test('admin can bulk assign project teams and create clients from pasted names', async () => {
    const login = await api('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: 'admin@example.test', password: 'old-admin-password' })
    });
    assert.equal(login.status, 200);
    const { cookie, csrfToken } = readSessionCookies(login);
    const writeHeaders = {
        Cookie: cookie,
        'X-CSRF-Token': csrfToken,
        'Content-Type': 'application/json'
    };
    database.prepare('INSERT INTO Clients (name) VALUES (?)').run('Formerly unassigned client');
    const pickerResponse = await api('/api/admin/clients', { headers: { Cookie: cookie } });
    assert.equal(pickerResponse.status, 200);
    assert.equal((await pickerResponse.json()).some(client => client.name === 'Formerly unassigned client'), false);

    const assignWorkers = await api('/api/admin/projects/202/workers', {
        method: 'POST',
        headers: writeHeaders,
        body: JSON.stringify({ workerIds: [11, 11] })
    });
    assert.equal(assignWorkers.status, 200);
    assert.equal((await assignWorkers.json()).assignedCount, 1);

    const invalidWorkers = await api('/api/admin/projects/202/workers', {
        method: 'POST',
        headers: writeHeaders,
        body: JSON.stringify({ workerIds: [11, 9999] })
    });
    assert.equal(invalidWorkers.status, 400);

    const assignClients = await api('/api/admin/projects/202/clients', {
        method: 'POST',
        headers: writeHeaders,
        body: JSON.stringify({ clientIds: [301, 302] })
    });
    assert.equal(assignClients.status, 200);
    assert.equal((await assignClients.json()).assignedCount, 2);

    const createClients = await api('/api/admin/clients/bulk', {
        method: 'POST',
        headers: writeHeaders,
        body: JSON.stringify({
            projectId: 202,
            names: 'Bulk Alpha\nBulk Beta\tBulk Gamma\nOne client\nbulk alpha\nFormerly unassigned client'
        })
    });
    assert.equal(createClients.status, 201);
    const result = await createClients.json();
    assert.deepEqual(result.createdNames, ['Bulk Alpha', 'Bulk Beta', 'Bulk Gamma']);
    assert.deepEqual(result.assignedExistingNames, ['Formerly unassigned client']);
    assert.deepEqual(result.alreadyAssignedNames, ['One client']);
    assert.deepEqual(result.duplicateInputNames, ['bulk alpha']);
    assert.deepEqual(result.skippedNames, ['One client']);
    assert.equal(database.prepare(`
        SELECT COUNT(*) AS total FROM Project_Clients pc
        JOIN Clients c ON c.id = pc.client_id
        WHERE pc.project_id = 202 AND c.name LIKE 'Bulk %'
    `).get().total, 3);
    assert.equal(database.prepare(`
        SELECT COUNT(*) AS total FROM Project_Clients pc
        JOIN Clients c ON c.id = pc.client_id
        WHERE pc.project_id = 202 AND c.name = 'Formerly unassigned client'
    `).get().total, 1);

    database.prepare('UPDATE Projects SET is_active = 0 WHERE id = 202').run();
    const archivedClientDetails = await api('/api/admin/clients/302', {
        headers: { Cookie: cookie }
    });
    assert.equal(archivedClientDetails.status, 200);
    assert.deepEqual((await archivedClientDetails.json()).projects, []);

    database.prepare('UPDATE Projects SET is_active = 1 WHERE id = 202').run();
    const restoredClientDetails = await api('/api/admin/clients/302', {
        headers: { Cookie: cookie }
    });
    assert.equal(restoredClientDetails.status, 200);
    assert.deepEqual((await restoredClientDetails.json()).projects.map(project => project.id), [202]);
});
