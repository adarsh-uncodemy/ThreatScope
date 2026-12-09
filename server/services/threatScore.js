const LogEvent = require('../models/LogEvent');
const Alert = require('../models/Alert');
const BlockedIP = require('../models/BlockedIP');

const SEV = { low: 5, medium: 15, high: 30, critical: 50 };

function levelFor(score) {
  if (score >= 80) return 'critical';
  if (score >= 55) return 'high';
  if (score >= 30) return 'medium';
  return 'low';
}

/** Per-IP threat score 0-100 = failures + alert severity + variety of malicious event types */
async function ipThreats({ limit = 50 } = {}) {
  const rows = await LogEvent.aggregate([
    {
      $group: {
        _id: '$ip',
        total: { $sum: 1 },
        failures: { $sum: { $cond: [{ $eq: ['$eventType', 'LOGIN_FAILURE'] }, 1, 0] } },
        successes: { $sum: { $cond: [{ $eq: ['$eventType', 'LOGIN_SUCCESS'] }, 1, 0] } },
        scans: { $sum: { $cond: [{ $eq: ['$eventType', 'PORT_SCAN'] }, 1, 0] } },
        users: { $addToSet: '$username' },
        country: { $first: '$country' },
        firstSeen: { $min: '$timestamp' },
        lastSeen: { $max: '$timestamp' }
      }
    },
    { $match: { $or: [{ failures: { $gt: 0 } }, { scans: { $gt: 0 } }] } }
  ]);

  const alerts = await Alert.find({ ip: { $in: rows.map(r => r._id) } }).lean();
  const alertsByIp = {};
  alerts.forEach(a => (alertsByIp[a.ip] = alertsByIp[a.ip] || []).push(a));
  const blocked = new Set((await BlockedIP.find().lean()).map(b => b.ip));

  const scored = rows.map(r => {
    const ipAlerts = alertsByIp[r._id] || [];
    let score = Math.min(35, r.failures * 1.5) + Math.min(20, r.scans * 1.2) + Math.min(15, r.users.length * 2);
    score += Math.min(50, ipAlerts.reduce((s, a) => s + SEV[a.severity], 0));
    score = Math.min(100, Math.round(score));
    return {
      ip: r._id, country: r.country, total: r.total, failures: r.failures, successes: r.successes,
      scans: r.scans, uniqueUsers: r.users.length, alerts: ipAlerts.length,
      firstSeen: r.firstSeen, lastSeen: r.lastSeen,
      score, level: levelFor(score), blocked: blocked.has(r._id)
    };
  });
  return scored.sort((a, b) => b.score - a.score).slice(0, limit);
}

module.exports = { ipThreats, levelFor };
