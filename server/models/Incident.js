const mongoose = require('mongoose');

const noteSchema = new mongoose.Schema({
  text: String,
  author: { type: String, default: 'analyst' },
  at: { type: Date, default: Date.now }
}, { _id: false });

const incidentSchema = new mongoose.Schema({
  ref: { type: String, unique: true },
  title: { type: String, required: true },
  summary: { type: String, default: '' },
  severity: { type: String, enum: ['low', 'medium', 'high', 'critical'], default: 'medium' },
  status: { type: String, enum: ['open', 'investigating', 'contained', 'resolved', 'false_positive'], default: 'open', index: true },
  assignee: { type: String, default: 'Unassigned' },
  ips: [String],
  usernames: [String],
  alerts: [{ type: mongoose.Schema.Types.ObjectId, ref: 'Alert' }],
  notes: [noteSchema],
  resolvedAt: Date
}, { timestamps: true });

incidentSchema.pre('save', async function (next) {
  if (!this.ref) {
    const count = await mongoose.model('Incident').countDocuments();
    this.ref = `INC-${String(count + 1).padStart(4, '0')}`;
  }
  next();
});

module.exports = mongoose.model('Incident', incidentSchema);
