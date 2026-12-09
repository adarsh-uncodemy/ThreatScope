require('dotenv').config();
const mongoose = require('mongoose');
const LogEvent = require('./models/LogEvent');
const Alert = require('./models/Alert');
const Incident = require('./models/Incident');
const BlockedIP = require('./models/BlockedIP');
const { runDetection } = require('./services/detector');

const DAY = 86400000;
const now = Date.now();
const rnd = (a, b) => Math.floor(Math.random() * (b - a + 1)) + a;
const pick = arr => arr[rnd(0, arr.length - 1)];

const USERS = ['alice', 'bob', 'carol', 'dave', 'erin', 'frank', 'grace', 'heidi', 'ivan', 'judy', 'admin', 'root', 'svc_backup', 'deploy'];
const NORMAL_IPS = [
  ['10.0.1.15', 'India'], ['10.0.1.22', 'India'], ['10.0.2.8', 'India'], ['192.168.5.40', 'India'],
  ['203.0.113.17', 'India'], ['198.51.100.23', 'United States'], ['203.0.113.88', 'Singapore'], ['198.51.100.77', 'United Kingdom']
];
const ATTACKERS = [
  ['185.220.101.4', 'Russia'], ['45.155.205.233', 'Netherlands'], ['103.74.19.90', 'China'],
  ['91.240.118.12', 'Ukraine'], ['223.71.167.11', 'China'], ['141.98.10.55', 'Lithuania']
];
const AGENTS = ['Mozilla/5.0 (Windows NT 10.0)', 'Mozilla/5.0 (Macintosh)', 'curl/8.4.0', 'python-requests/2.31', 'OpenSSH_8.9'];
const RES = ['/dashboard', '/api/users', '/reports/q3.xlsx', '/hr/payroll.csv', '/admin/settings', '/vpn/login'];

const events = [];
const add = (ts, ip, country, username, eventType, extra = {}) => events.push({
  timestamp: new Date(ts), ip, country, username, eventType,
  status: eventType === 'LOGIN_FAILURE' ? 'failure' : 'success',
  userAgent: pick(AGENTS), ...extra
});

function businessHour(dayStart) { return dayStart + rnd(8, 19) * 3600000 + rnd(0, 59) * 60000; }

(async () => {
  await mongoose.connect(process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/threatscope');
  await Promise.all([LogEvent.deleteMany({}), Alert.deleteMany({}), Incident.deleteMany({}), BlockedIP.deleteMany({})]);

  // 1. Normal traffic – 30 days
  for (let d = 29; d >= 0; d--) {
    const dayStart = new Date(now - d * DAY).setUTCHours(0, 0, 0, 0);
    const n = rnd(60, 110);
    for (let i = 0; i < n; i++) {
      const [ip, c] = pick(NORMAL_IPS);
      const u = pick(USERS.slice(0, 10));
      const t = businessHour(dayStart);
      const r = Math.random();
      if (r < 0.12) add(t, ip, c, u, 'LOGIN_FAILURE'); // typos
      else if (r < 0.62) add(t, ip, c, u, 'LOGIN_SUCCESS');
      else if (r < 0.80) add(t, ip, c, u, 'FILE_ACCESS', { resource: pick(RES), bytes: rnd(1e3, 5e6) });
      else if (r < 0.88) add(t, ip, c, u, 'LOGOUT');
      else if (r < 0.92) add(t, ip, c, u, 'PASSWORD_RESET');
      else add(t, ip, c, u, 'DATA_EXPORT', { resource: pick(RES), bytes: rnd(1e5, 2e7) });
    }
  }

  // 2. Brute force – attacker hammers admin/root a few times over the month
  [[2, 0], [6, 1], [11, 0], [19, 2]].forEach(([daysAgo, ai]) => {
    const [ip, c] = ATTACKERS[ai];
    const start = new Date(now - daysAgo * DAY).setUTCHours(rnd(1, 4), rnd(0, 40), 0, 0);
    const n = rnd(30, 70);
    for (let i = 0; i < n; i++) add(start + i * rnd(3, 12) * 1000, ip, c, pick(['admin', 'root', 'admin']), 'LOGIN_FAILURE');
  });

  // 3. Password spraying – one IP, many usernames, low and slow
  {
    const [ip, c] = ATTACKERS[1];
    const start = now - 4 * DAY;
    USERS.forEach((u, i) => { for (let k = 0; k < 2; k++) add(start + i * 45000 + k * 600000, ip, c, u, 'LOGIN_FAILURE'); });
  }

  // 4. Account takeover – failures then success
  {
    const [ip, c] = ATTACKERS[2];
    const start = now - 1 * DAY - 3 * 3600000;
    for (let i = 0; i < 9; i++) add(start + i * 20000, ip, c, 'carol', 'LOGIN_FAILURE');
    add(start + 9 * 20000 + 15000, ip, c, 'carol', 'LOGIN_SUCCESS');
    add(start + 9 * 20000 + 120000, ip, c, 'carol', 'PRIVILEGE_ESCALATION', { resource: 'sudo su -' });
    add(start + 9 * 20000 + 240000, ip, c, 'carol', 'DATA_EXPORT', { resource: '/hr/payroll.csv', bytes: 48e6 });
  }

  // 5. Port scans
  [[3, 3], [9, 4]].forEach(([daysAgo, ai]) => {
    const [ip, c] = ATTACKERS[ai];
    const start = now - daysAgo * DAY;
    [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 5432, 6379, 8080, 9200, 27017]
      .forEach((p, i) => add(start + i * 800, ip, c, 'unknown', 'PORT_SCAN', { resource: `tcp/${p}` }));
  });

  // 6. Impossible travel
  {
    const t = now - 5 * DAY;
    add(t, '203.0.113.17', 'India', 'grace', 'LOGIN_SUCCESS');
    add(t + 18 * 60000, ATTACKERS[5][0], 'Lithuania', 'grace', 'LOGIN_SUCCESS');
  }

  // 7. Off-hours privileged activity
  {
    const t = new Date(now - 7 * DAY).setUTCHours(2, 14, 0, 0);
    add(t, '10.0.1.22', 'India', 'deploy', 'PRIVILEGE_ESCALATION', { resource: 'chmod 777 /etc' });
    add(t + 600000, '10.0.1.22', 'India', 'deploy', 'DATA_EXPORT', { resource: '/db/customers.sql', bytes: 9e7 });
  }

  await LogEvent.insertMany(events);
  const d = await runDetection();

  // Seed a couple of incidents & a blocked IP so the UI is populated
  const alerts = await Alert.find({ $or: [{ rule: 'SUCCESS_AFTER_FAILURES' }, { rule: 'PASSWORD_SPRAY' }] });
  if (alerts.length) {
    const inc = await Incident.create({
      title: 'Account takeover – carol', severity: 'critical', status: 'investigating', assignee: 'S. Mehta',
      summary: alerts.map(a => `• ${a.title} – ${a.description}`).join('\n'),
      ips: [...new Set(alerts.map(a => a.ip))], usernames: ['carol'], alerts: alerts.map(a => a._id),
      notes: [{ text: 'Forced password reset and revoked active sessions.', author: 'S. Mehta' }]
    });
    await Alert.updateMany({ _id: { $in: alerts.map(a => a._id) } }, { incident: inc._id });
  }
  const bf = await Alert.findOne({ rule: 'BRUTE_FORCE' });
  if (bf) {
    const old = await Incident.create({
      title: 'SSH brute force from ' + bf.ip, severity: 'high', status: 'resolved', assignee: 'R. Khan',
      summary: bf.description, ips: [bf.ip], alerts: [bf._id], resolvedAt: new Date(),
      notes: [{ text: 'IP blocked at firewall. No successful logins observed.', author: 'R. Khan' }]
    });
    await Alert.findByIdAndUpdate(bf._id, { incident: old._id });
    await BlockedIP.create({ ip: bf.ip, reason: 'Brute-force source (INC resolved)' });
  }

  console.log(`Seeded ${events.length} log events, ${d.created} alerts.`);
  await mongoose.disconnect();
})().catch(e => { console.error(e); process.exit(1); });
