const router = require('express').Router();
const Alert = require('../models/Alert');
const Incident = require('../models/Incident');
const BlockedIP = require('../models/BlockedIP');
const { runDetection } = require('../services/detector');

router.get('/', async (req, res, next) => {
  try {
    const { severity, rule, unassigned } = req.query;
    const q = {};
    if (severity) q.severity = severity;
    if (rule) q.rule = rule;
    if (unassigned === 'true') q.incident = null;
    const order = { critical: 0, high: 1, medium: 2, low: 3 };
    const items = await Alert.find(q).sort({ lastSeen: -1 }).limit(500).lean();
    items.sort((a, b) => order[a.severity] - order[b.severity] || new Date(b.lastSeen) - new Date(a.lastSeen));
    res.json(items);
  } catch (e) { next(e); }
});

router.get('/summary', async (_req, res, next) => {
  try {
    const [bySeverity, byRule] = await Promise.all([
      Alert.aggregate([{ $group: { _id: '$severity', count: { $sum: 1 } } }]),
      Alert.aggregate([{ $group: { _id: '$rule', count: { $sum: 1 } } }, { $sort: { count: -1 } }])
    ]);
    res.json({
      bySeverity: bySeverity.map(s => ({ severity: s._id, count: s.count })),
      byRule: byRule.map(r => ({ rule: r._id, count: r.count }))
    });
  } catch (e) { next(e); }
});

router.post('/scan', async (_req, res, next) => {
  try { res.json(await runDetection()); } catch (e) { next(e); }
});

// Escalate one or more alerts into an incident
router.post('/escalate', async (req, res, next) => {
  try {
    const { alertIds = [], title, assignee } = req.body;
    const alerts = await Alert.find({ _id: { $in: alertIds } });
    if (!alerts.length) return res.status(400).json({ message: 'No alerts selected' });
    const rank = { low: 0, medium: 1, high: 2, critical: 3 };
    const severity = alerts.reduce((s, a) => (rank[a.severity] > rank[s] ? a.severity : s), 'low');
    const incident = await Incident.create({
      title: title || alerts[0].title,
      summary: alerts.map(a => `• ${a.title} – ${a.description}`).join('\n'),
      severity, assignee: assignee || 'Unassigned',
      ips: [...new Set(alerts.map(a => a.ip).filter(Boolean))],
      usernames: [...new Set(alerts.map(a => a.username).filter(Boolean))],
      alerts: alerts.map(a => a._id)
    });
    await Alert.updateMany({ _id: { $in: alerts.map(a => a._id) } }, { incident: incident._id });
    res.status(201).json(incident);
  } catch (e) { next(e); }
});

router.delete('/:id', async (req, res, next) => {
  try { await Alert.findByIdAndDelete(req.params.id); res.json({ ok: true }); } catch (e) { next(e); }
});

// Blocklist
router.get('/blocklist/all', async (_req, res, next) => {
  try { res.json(await BlockedIP.find().sort({ createdAt: -1 }).lean()); } catch (e) { next(e); }
});
router.post('/blocklist', async (req, res, next) => {
  try {
    const { ip, reason } = req.body;
    if (!ip) return res.status(400).json({ message: 'ip is required' });
    const b = await BlockedIP.findOneAndUpdate({ ip }, { ip, reason }, { upsert: true, new: true });
    res.status(201).json(b);
  } catch (e) { next(e); }
});
router.delete('/blocklist/:ip', async (req, res, next) => {
  try { await BlockedIP.deleteOne({ ip: req.params.ip }); res.json({ ok: true }); } catch (e) { next(e); }
});

module.exports = router;
