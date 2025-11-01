const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cryptoService = require('../services/cryptoService');
const User = require('../models/userModel');

const register = async (req, res, next) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ message: 'username and password required' });
    const existing = await User.findOne({ username });
    if (existing) return res.status(409).json({ message: 'username taken' });

    const saltRounds = 12;
    const passwordHash = await bcrypt.hash(password, saltRounds);

    // masterKey and RSA key pair
    const masterKey = crypto.randomBytes(32);
    const { publicKey, privateKey } = cryptoService.generateRsaKeyPair();

    // KEK salt
    const kekSalt = crypto.randomBytes(16).toString('hex');
    const kek = cryptoService.deriveKek(password, kekSalt);

    const encryptedMasterKey = cryptoService.encryptWithAesGcm(masterKey, kek);
    const encryptedPrivateKey = cryptoService.encryptWithAesGcm(Buffer.from(privateKey, 'utf8'), kek);

    const user = new User({
      username,
      passwordHash,
      publicKey,
      encryptedPrivateKey,
      encryptedMasterKey,
      kekSalt
    });
    await user.save();
    return res.status(201).json({ message: 'user created' });
  } catch (err) {
    next(err);
  }
};

const login = async (req, res, next) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ message: 'username and password required' });
    const user = await User.findOne({ username });
    if (!user) return res.status(401).json({ message: 'invalid credentials' });

    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) return res.status(401).json({ message: 'invalid credentials' });

    // derive KEK and decrypt keys
    const kek = cryptoService.deriveKek(password, user.kekSalt);
    const plaintextMasterKey = cryptoService.decryptWithAesGcm(user.encryptedMasterKey, kek); // Buffer
    const plaintextPrivateKey = cryptoService.decryptWithAesGcm(user.encryptedPrivateKey, kek); // Buffer

    // sign token
    const token = jwt.sign({ userId: user._id }, process.env.JWT_SECRET || 'devsecret', { expiresIn: '8h' });

    // return token and keys (masterKey base64, privateKey PEM utf8)
    return res.json({ token, masterKey: plaintextMasterKey.toString('base64'), privateKey: plaintextPrivateKey.toString('utf8') });
  } catch (err) {
    next(err);
  }
};

const me = async (req, res, next) => {
  try {
    const user = await User.findById(req.userId).select('username _id');
    if (!user) return res.status(404).json({ message: 'not found' });
    res.json({ id: user._id, username: user.username });
  } catch (err) {
    next(err);
  }
};

module.exports = { register, login, me };
