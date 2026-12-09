const mongoose = require('mongoose');

module.exports = mongoose.model('BlockedIP', new mongoose.Schema({
  ip: { type: String, unique: true, required: true },
  reason: { type: String, default: '' }
}, { timestamps: true }));
