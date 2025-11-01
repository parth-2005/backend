const mongoose = require('mongoose');

const UserSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true, index: true },
  passwordHash: { type: String, required: true },
  publicKey: { type: String, required: true },
  encryptedPrivateKey: { type: String, required: true },
  encryptedMasterKey: { type: String, required: true },
  kekSalt: { type: String, required: true } // hex-encoded salt used to derive KEK
}, { timestamps: true });

module.exports = mongoose.model('User', UserSchema);
