const LogEvent = require('../models/LogEvent');
const Alert = require('../models/Alert');

const cfg = () => ({
  bfThreshold: Number(process.env.BRUTE_FORCE_THRESHOLD) || 5,
  bfWindowMs: (Number(process.env.BRUTE_FORCE_WINDOW_MIN) || 10) * 60 * 1000,
  sprayUsers: Number(process.env.SPRAY_USER_THRESHOLD) || 5
});

const bucket = (d, ms) => Math.floor(new Date(d).getTime() / ms);

async function save(candidates) {
  let created = 0;
  for (const c of candidates) {
    const exists = await Alert.findOne({ fingerprint: c.fingerprint });
    if (!exists) { await Alert.create(c); created++; }
  }
  return created;
}

/** Rule 1: Brute force – N failures from one IP inside a sliding window */
async function bruteForce(cfgv) {
  const fails = await LogEvent.find({ eventType: 'LOGIN_FAILURE' }).sort({ timestamp: 1 }).lean();
  const byIp = {};
  fails.forEach(e => (byIp[e.ip] = byIp[e.ip] || []).push(e));
  const out = [];
  for (const [ip, evs] of Object.entries(byIp)) {
    let start = 0;
    for (let i = 0; i < evs.length; i++) {
      while (evs[i].timestamp - evs[start].timestamp > cfgv.bfWindowMs) start++;
      const count = i - start + 1;
      if (count >= cfgv.bfThreshold) {
        const first = evs[start].timestamp;
        const users = [...new Set(evs.slice(start, i + 1).map(e => e.username))];
        out.push({
          rule: 'BRUTE_FORCE',
          title: `Brute-force login attempts from ${ip}`,
          description: `${count}+ failed logins within ${cfgv.bfWindowMs / 60000} minutes targeting ${users.slice(0, 3).join(', ')}`,
          severity: count >= cfgv.bfThreshold * 3 ? 'critical' : 'high',
          ip, eventCount: count, firstSeen: first, lastSeen: evs[i].timestamp,
          fingerprint: `BF|${ip}|${bucket(first, 60 * 60 * 1000)}`
        });
        start = i + 1; // jump past this burst
      }
    }
  }
  // keep strongest per fingerprint
  const m = new Map();
  out.forEach(a => { const p = m.get(a.fingerprint); if (!p || a.eventCount > p.eventCount) m.set(a.fingerprint, a); });
  return [...m.values()];
}

/** Rule 2: Password spraying – one IP failing against many different usernames */
async function passwordSpray(cfgv) {
  const rows = await LogEvent.aggregate([
    { $match: { eventType: 'LOGIN_FAILURE' } },
    { $group: { _id: '$ip', users: { $addToSet: '$username' }, count: { $sum: 1 }, first: { $min: '$timestamp' }, last: { $max: '$timestamp' } } },
    { $match: { $expr: { $gte: [{ $size: '$users' }, cfgv.sprayUsers] } } }
  ]);
  return rows.map(r => ({
    rule: 'PASSWORD_SPRAY',
    title: `Password spraying from ${r._id}`,
    description: `${r.users.length} distinct accounts targeted with ${r.count} failed logins`,
    severity: r.users.length >= 10 ? 'critical' : 'high',
    ip: r._id, eventCount: r.count, firstSeen: r.first, lastSeen: r.last,
    fingerprint: `SPRAY|${r._id}`
  }));
}

/** Rule 3: Successful login right after a failure streak (possible compromise) */
async function successAfterFailures() {
  const evs = await LogEvent.find({ eventType: { $in: ['LOGIN_FAILURE', 'LOGIN_SUCCESS'] } }).sort({ timestamp: 1 }).lean();
  const streak = {};
  const out = [];
  for (const e of evs) {
    const key = `${e.ip}|${e.username}`;
    if (e.eventType === 'LOGIN_FAILURE') { streak[key] = (streak[key] || 0) + 1; continue; }
    if ((streak[key] || 0) >= 4) {
      out.push({
        rule: 'SUCCESS_AFTER_FAILURES',
        title: `Possible account takeover: ${e.username}`,
        description: `Successful login from ${e.ip} after ${streak[key]} consecutive failures`,
        severity: 'critical', ip: e.ip, username: e.username, eventCount: streak[key] + 1,
        firstSeen: e.timestamp, lastSeen: e.timestamp,
        fingerprint: `SAF|${key}|${bucket(e.timestamp, 60 * 60 * 1000)}`
      });
    }
    streak[key] = 0;
  }
  return out;
}

/** Rule 4: Off-hours activity (00:00–05:00 UTC) for privileged / sensitive actions */
async function offHours() {
  const rows = await LogEvent.aggregate([
    { $match: { eventType: { $in: ['PRIVILEGE_ESCALATION', 'DATA_EXPORT'] } } },
    { $addFields: { hour: { $hour: '$timestamp' } } },
    { $match: { hour: { $lt: 5 } } }
  ]);
  return rows.map(r => ({
    rule: 'OFF_HOURS_ACTIVITY',
    title: `Off-hours ${r.eventType.replace('_', ' ').toLowerCase()} by ${r.username}`,
    description: `${r.eventType} at ${new Date(r.timestamp).toISOString()} from ${r.ip}`,
    severity: r.eventType === 'PRIVILEGE_ESCALATION' ? 'high' : 'medium',
    ip: r.ip, username: r.username, eventCount: 1, firstSeen: r.timestamp, lastSeen: r.timestamp,
    fingerprint: `OFF|${r._id}`
  }));
}

/** Rule 5: Port scanning – many PORT_SCAN events from one IP */
async function portScan() {
  const rows = await LogEvent.aggregate([
    { $match: { eventType: 'PORT_SCAN' } },
    { $group: { _id: '$ip', count: { $sum: 1 }, ports: { $addToSet: '$resource' }, first: { $min: '$timestamp' }, last: { $max: '$timestamp' } } },
    { $match: { count: { $gte: 8 } } }
  ]);
  return rows.map(r => ({
    rule: 'PORT_SCAN',
    title: `Port scan detected from ${r._id}`,
    description: `${r.ports.length} distinct ports probed (${r.count} probes)`,
    severity: r.count >= 25 ? 'high' : 'medium',
    ip: r._id, eventCount: r.count, firstSeen: r.first, lastSeen: r.last,
    fingerprint: `SCAN|${r._id}`
  }));
}

/** Rule 6: Impossible travel – same user succeeds from 2+ countries within 1 hour */
async function impossibleTravel() {
  const evs = await LogEvent.find({ eventType: 'LOGIN_SUCCESS', country: { $ne: 'Unknown' } }).sort({ timestamp: 1 }).lean();
  const last = {};
  const out = [];
  for (const e of evs) {
    const p = last[e.username];
    if (p && p.country !== e.country && e.timestamp - p.timestamp < 60 * 60 * 1000) {
      out.push({
        rule: 'IMPOSSIBLE_TRAVEL',
        title: `Impossible travel for ${e.username}`,
        description: `Login from ${p.country} (${p.ip}) then ${e.country} (${e.ip}) within ${Math.round((e.timestamp - p.timestamp) / 60000)} minutes`,
        severity: 'high', ip: e.ip, username: e.username, eventCount: 2,
        firstSeen: p.timestamp, lastSeen: e.timestamp,
        fingerprint: `TRAVEL|${e.username}|${bucket(e.timestamp, 3600000)}`
      });
    }
    last[e.username] = e;
  }
  return out;
}

async function runDetection() {
  const c = cfg();
  const results = await Promise.all([
    bruteForce(c), passwordSpray(c), successAfterFailures(), offHours(), portScan(), impossibleTravel()
  ]);
  const candidates = results.flat();
  const created = await save(candidates);
  return { evaluated: candidates.length, created };
}

module.exports = { runDetection };
