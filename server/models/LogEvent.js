const mongoose = require('mongoose');

const logEventSchema = new mongoose.Schema({
  timestamp: { type: Date, required: true, index: true },
  ip: { type: String, required: true, index: true },
  username: { type: String, default: 'unknown', index: true },
  eventType: {
    type: String,
    enum: ['LOGIN_SUCCESS', 'LOGIN_FAILURE', 'PASSWORD_RESET', 'PRIVILEGE_ESCALATION', 'FILE_ACCESS', 'PORT_SCAN', 'DATA_EXPORT', 'LOGOUT'],
    required: true,
    index: true
  },
  status: { type: String, enum: ['success', 'failure'], default: 'success' },
  country: { type: String, default: 'Unknown' },
  userAgent: { type: String, default: '' },
  resource: { type: String, default: '' },
  bytes: { type: Number, default: 0 }
}, { timestamps: true });

module.exports = mongoose.model('LogEvent', logEventSchema);
