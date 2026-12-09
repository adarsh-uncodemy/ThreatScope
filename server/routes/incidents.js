const router = require('express').Router();
const Incident = require('../models/Incident');
const Alert = require('../models/Alert');
const LogEvent = require('../models/LogEvent');

router.get('/', async (req, res, next) => {
  try {
    const q = {};
    if (req.query.status) q.status = req.query.status;
    if (req.query.severity) q.severity = req.query.severity;
    res.json(await Incident.find(q).sort({ createdAt: -1 }).lean());
  } catch (e) { next(e); }
});

router.get('/stats', async (_req, res, next) => {
  try {
    const [byStatus, bySeverity] = await Promise.all([
      Incident.aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }]),
      Incident.aggregate([{ $group: { _id: '$severity', count: { $sum: 1 } } }])
    ]);
    const resolved = await Incident.find({ resolvedAt: { $ne: null } }).lean();
    const mttr = resolved.length ? resolved.reduce((s, i) => s + (i.resolvedAt - i.createdAt), 0) / resolved.length / 3600000 : 0;
    res.json({
      byStatus: byStatus.map(s => ({ status: s._id, count: s.count })),
      bySeverity: bySeverity.map(s => ({ severity: s._id, count: s.count })),
      mttrHours: +mttr.toFixed(1)
    });
  } catch (e) { next(e); }
});

router.get('/:id', async (req, res, next) => {
  try {
    const incident = await Incident.findById(req.params.id).populate('alerts').lean();
    if (!incident) return res.status(404).json({ message: 'Incident not found' });
    res.json(incident);
  } catch (e) { next(e); }
});

router.post('/', async (req, res, next) => {
  try { res.status(201).json(await Incident.create(req.body)); } catch (e) { next(e); }
});

router.patch('/:id', async (req, res, next) => {
  try {
    const allowed = ['title', 'summary', 'severity', 'status', 'assignee'];
    const patch = Object.fromEntries(Object.entries(req.body).filter(([k]) => allowed.includes(k)));
    if (patch.status === 'resolved' || patch.status === 'false_positive') patch.resolvedAt = new Date();
    else if (patch.status) patch.resolvedAt = null;
    const inc = await Incident.findByIdAndUpdate(req.params.id, patch, { new: true });
    if (!inc) return res.status(404).json({ message: 'Incident not found' });
    res.json(inc);
  } catch (e) { next(e); }
});

router.post('/:id/notes', async (req, res, next) => {
  try {
    const inc = await Incident.findByIdAndUpdate(req.params.id, { $push: { notes: { text: req.body.text, author: req.body.author || 'analyst' } } }, { new: true });
    if (!inc) return res.status(404).json({ message: 'Incident not found' });
    res.json(inc);
  } catch (e) { next(e); }
});

router.delete('/:id', async (req, res, next) => {
  try {
    await Alert.updateMany({ incident: req.params.id }, { incident: null });
    await Incident.findByIdAndDelete(req.params.id);
    res.json({ ok: true });
  } catch (e) { next(e); }
});

// Printable / exportable incident report
router.get('/:id/report', async (req, res, next) => {
  try {
    const inc = await Incident.findById(req.params.id).populate('alerts').lean();
    if (!inc) return res.status(404).json({ message: 'Incident not found' });
    const events = await LogEvent.find({ ip: { $in: inc.ips } }).sort({ timestamp: -1 }).limit(50).lean();
    const report = { generatedAt: new Date(), incident: inc, relatedEvents: events };
    if (req.query.format === 'csv') {
      const rows = [['timestamp', 'ip', 'username', 'eventType', 'status', 'country']].concat(
        events.map(e => [e.timestamp.toISOString(), e.ip, e.username, e.eventType, e.status, e.country]));
      res.setHeader('Content-Type', 'text/csv');
      res.setHeader('Content-Disposition', `attachment; filename=${inc.ref}.csv`);
      return res.send(rows.map(r => r.join(',')).join('\n'));
    }
    res.json(report);
  } catch (e) { next(e); }
});

module.exports = router;
