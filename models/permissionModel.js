const mongoose = require('mongoose');

const PermissionSchema = new mongoose.Schema({
  file: { type: mongoose.Schema.Types.ObjectId, ref: 'File', required: true },
  user: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  encryptedFileKey: { type: String, required: true },
  keyType: { type: String, enum: ['MASTER', 'RSA'], required: true }
}, { timestamps: true });

module.exports = mongoose.model('Permission', PermissionSchema);
