const router = require('express').Router();
const LogEvent = require('../models/LogEvent');
const Alert = require('../models/Alert');
const Incident = require('../models/Incident');
const { ipThreats } = require('../services/threatScore');

const rangeMatch = (req) => {
  const days = Number(req.query.days) || 30;
  return { timestamp: { $gte: new Date(Date.now() - days * 86400000) } };
};

// KPI overview
router.get('/overview', async (req, res, next) => {
  try {
    const match = rangeMatch(req);
    const [totals] = await LogEvent.aggregate([
      { $match: match },
      { $group: {
        _id: null,
        events: { $sum: 1 },
        failures: { $sum: { $cond: [{ $eq: ['$eventType', 'LOGIN_FAILURE'] }, 1, 0] } },
        successes: { $sum: { $cond: [{ $eq: ['$eventType', 'LOGIN_SUCCESS'] }, 1, 0] } },
        ips: { $addToSet: '$ip' }
      } }
    ]);
    const [openAlerts, criticalAlerts, openIncidents] = await Promise.all([
      Alert.countDocuments({ incident: null }),
      Alert.countDocuments({ severity: 'critical' }),
      Incident.countDocuments({ status: { $in: ['open', 'investigating'] } })
    ]);
    const t = totals || { events: 0, failures: 0, successes: 0, ips: [] };
    const attempts = t.failures + t.successes;
    res.json({
      events: t.events, failures: t.failures, successes: t.successes,
      failureRate: attempts ? +(t.failures / attempts * 100).toFixed(1) : 0,
      uniqueIps: t.ips.length, openAlerts, criticalAlerts, openIncidents
    });
  } catch (e) { next(e); }
});

// Timeline (hourly for <=3 days, otherwise daily)
router.get('/timeline', async (req, res, next) => {
  try {
    const days = Number(req.query.days) || 30;
    const unit = days <= 3 ? '%Y-%m-%d %H:00' : '%Y-%m-%d';
    const rows = await LogEvent.aggregate([
      { $match: rangeMatch(req) },
      { $group: {
        _id: { $dateToString: { format: unit, date: '$timestamp' } },
        failures: { $sum: { $cond: [{ $eq: ['$eventType', 'LOGIN_FAILURE'] }, 1, 0] } },
        successes: { $sum: { $cond: [{ $eq: ['$eventType', 'LOGIN_SUCCESS'] }, 1, 0] } },
        other: { $sum: { $cond: [{ $in: ['$eventType', ['LOGIN_FAILURE', 'LOGIN_SUCCESS']] }, 0, 1] } }
      } },
      { $sort: { _id: 1 } }
    ]);
    res.json(rows.map(r => ({ label: r._id, failures: r.failures, successes: r.successes, other: r.other })));
  } catch (e) { next(e); }
});

// Login failure analytics
router.get('/login-failures', async (req, res, next) => {
  try {
    const base = { eventType: 'LOGIN_FAILURE', ...rangeMatch(req) };
    const [byUser, byIp, byHour, byCountry, byDay] = await Promise.all([
      LogEvent.aggregate([{ $match: base }, { $group: { _id: '$username', count: { $sum: 1 }, ips: { $addToSet: '$ip' } } },
        { $sort: { count: -1 } }, { $limit: 10 }, { $project: { username: '$_id', count: 1, uniqueIps: { $size: '$ips' }, _id: 0 } }]),
      LogEvent.aggregate([{ $match: base }, { $group: { _id: '$ip', count: { $sum: 1 }, users: { $addToSet: '$username' }, country: { $first: '$country' } } },
        { $sort: { count: -1 } }, { $limit: 10 }, { $project: { ip: '$_id', count: 1, country: 1, uniqueUsers: { $size: '$users' }, _id: 0 } }]),
      LogEvent.aggregate([{ $match: base }, { $group: { _id: { $hour: '$timestamp' }, count: { $sum: 1 } } }, { $sort: { _id: 1 } }]),
      LogEvent.aggregate([{ $match: base }, { $group: { _id: '$country', count: { $sum: 1 } } }, { $sort: { count: -1 } }, { $limit: 8 }]),
      LogEvent.aggregate([{ $match: base }, { $group: { _id: { $dateToString: { format: '%Y-%m-%d', date: '$timestamp' } }, count: { $sum: 1 } } }, { $sort: { _id: 1 } }])
    ]);
    const hours = Array.from({ length: 24 }, (_, h) => ({ hour: `${String(h).padStart(2, '0')}:00`, count: (byHour.find(x => x._id === h) || {}).count || 0 }));
    res.json({
      byUser, byIp, byHour: hours,
      byCountry: byCountry.map(c => ({ country: c._id, count: c.count })),
      byDay: byDay.map(d => ({ day: d._id, count: d.count }))
    });
  } catch (e) { next(e); }
});

// Event type distribution
router.get('/event-types', async (req, res, next) => {
  try {
    const rows = await LogEvent.aggregate([{ $match: rangeMatch(req) }, { $group: { _id: '$eventType', count: { $sum: 1 } } }, { $sort: { count: -1 } }]);
    res.json(rows.map(r => ({ type: r._id, count: r.count })));
  } catch (e) { next(e); }
});

// IP threat table
router.get('/ip-threats', async (req, res, next) => {
  try { res.json(await ipThreats({ limit: Number(req.query.limit) || 50 })); } catch (e) { next(e); }
});

// Single IP drill-down
router.get('/ip/:ip', async (req, res, next) => {
  try {
    const ip = req.params.ip;
    const [events, alerts, summary] = await Promise.all([
      LogEvent.find({ ip }).sort({ timestamp: -1 }).limit(100).lean(),
      Alert.find({ ip }).sort({ lastSeen: -1 }).lean(),
      LogEvent.aggregate([{ $match: { ip } }, { $group: { _id: '$eventType', count: { $sum: 1 } } }])
    ]);
    res.json({ ip, events, alerts, summary: summary.map(s => ({ type: s._id, count: s.count })) });
  } catch (e) { next(e); }
});

module.exports = router;
