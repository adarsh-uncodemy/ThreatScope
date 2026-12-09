const mongoose = require('mongoose');

const alertSchema = new mongoose.Schema({
  rule: { type: String, required: true, index: true },
  title: { type: String, required: true },
  description: { type: String, default: '' },
  severity: { type: String, enum: ['low', 'medium', 'high', 'critical'], default: 'medium', index: true },
  ip: { type: String, index: true },
  username: { type: String },
  eventCount: { type: Number, default: 0 },
  firstSeen: Date,
  lastSeen: Date,
  incident: { type: mongoose.Schema.Types.ObjectId, ref: 'Incident', default: null },
  fingerprint: { type: String, unique: true, index: true }
}, { timestamps: true });

module.exports = mongoose.model('Alert', alertSchema);
