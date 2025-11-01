const crypto = require('crypto');

const deriveKek = (password, saltHex, iterations = 100000, keyLen = 32) => {
  const salt = Buffer.from(saltHex, 'hex');
  return crypto.pbkdf2Sync(password, salt, iterations, keyLen, 'sha256');
};

const encryptWithAesGcm = (plaintext, key) => {
  // plaintext: Buffer
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  // store as iv:tag:ciphertext (base64)
  return Buffer.concat([iv, tag, ct]).toString('base64');
};

const decryptWithAesGcm = (b64Combined, key) => {
  const combined = Buffer.from(b64Combined, 'base64');
  const iv = combined.slice(0, 12);
  const tag = combined.slice(12, 28);
  const ct = combined.slice(28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
  return pt; // Buffer
};

const generateRsaKeyPair = () => {
  return crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
};

const rsaEncrypt = (plaintextBuffer, publicKeyPem) => {
  return crypto.publicEncrypt({ key: publicKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING }, plaintextBuffer).toString('base64');
};

const rsaDecrypt = (b64Ciphertext, privateKeyPem) => {
  const ct = Buffer.from(b64Ciphertext, 'base64');
  const pt = crypto.privateDecrypt({ key: privateKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING }, ct);
  return pt; // Buffer
};

module.exports = {
  deriveKek,
  encryptWithAesGcm,
  decryptWithAesGcm,
  generateRsaKeyPair,
  rsaEncrypt,
  rsaDecrypt
};
