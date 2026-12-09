const router = require('express').Router();
const multer = require('multer');
const LogEvent = require('../models/LogEvent');
const { parseLogs } = require('../utils/parser');
const { runDetection } = require('../services/detector');

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 25 * 1024 * 1024 } });

// Search & filter
router.get('/', async (req, res, next) => {
  try {
    const { type, ip, user, from, to, page = 1, limit = 25 } = req.query;
    const q = {};
    if (type) q.eventType = type;
    if (ip) q.ip = new RegExp('^' + ip.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    if (user) q.username = new RegExp(user.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i');
    if (from || to) q.timestamp = { ...(from && { $gte: new Date(from) }), ...(to && { $lte: new Date(to) }) };
    const p = Math.max(1, Number(page)), l = Math.min(200, Number(limit));
    const [items, total] = await Promise.all([
      LogEvent.find(q).sort({ timestamp: -1 }).skip((p - 1) * l).limit(l).lean(),
      LogEvent.countDocuments(q)
    ]);
    res.json({ items, total, page: p, pages: Math.ceil(total / l) });
  } catch (e) { next(e); }
});

// Upload log file (JSON / NDJSON / CSV / sshd auth.log)
router.post('/upload', upload.single('file'), async (req, res, next) => {
  try {
    if (!req.file) return res.status(400).json({ message: 'No file uploaded' });
    const events = parseLogs(req.file.buffer.toString('utf8'), req.file.originalname.toLowerCase());
    if (!events.length) return res.status(422).json({ message: 'No valid log events found in file' });
    await LogEvent.insertMany(events, { ordered: false });
    const detection = await runDetection();
    res.json({ imported: events.length, detection });
  } catch (e) { next(e); }
});

// Ingest a single event or batch via API (e.g. from an agent / webhook)
router.post('/ingest', async (req, res, next) => {
  try {
    const events = parseLogs(JSON.stringify(Array.isArray(req.body) ? req.body : [req.body]));
    if (!events.length) return res.status(422).json({ message: 'Invalid event payload' });
    await LogEvent.insertMany(events);
    const detection = await runDetection();
    res.status(201).json({ imported: events.length, detection });
  } catch (e) { next(e); }
});

router.delete('/', async (_req, res, next) => {
  try { const r = await LogEvent.deleteMany({}); res.json({ deleted: r.deletedCount }); } catch (e) { next(e); }
});

module.exports = router;
