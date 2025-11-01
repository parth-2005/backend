const crypto = require('crypto');
const { S3Client, PutObjectCommand, GetObjectCommand, DeleteObjectCommand } = require('@aws-sdk/client-s3');
const stream = require('stream');
const { promisify } = require('util');

const pipeline = promisify(stream.pipeline);

const File = require('../models/fileModel');
const Permission = require('../models/permissionModel');
const User = require('../models/userModel');
const cryptoService = require('../services/cryptoService');

// S3 client
const s3Client = new S3Client({
  region: process.env.AWS_REGION,
  credentials: process.env.AWS_ACCESS_KEY_ID ? {
    accessKeyId: process.env.AWS_ACCESS_KEY_ID,
    secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY,
  } : undefined,
});

const bucketName = process.env.AWS_S3_BUCKET_NAME;
if (!bucketName) console.warn('AWS_S3_BUCKET_NAME not set; uploads will fail until configured');

// helper: convert readable stream to buffer
const streamToBuffer = async (readable) => {
  const chunks = [];
  for await (const chunk of readable) chunks.push(chunk instanceof Buffer ? chunk : Buffer.from(chunk));
  return Buffer.concat(chunks);
};

// Upload a file to S3: expects req.file.buffer (provided by multer memoryStorage) and req.body.masterKey (base64)
const uploadFile = async (req, res, next) => {
  try {
    const userId = req.userId;
    const file = req.file;
    const { masterKey } = req.body; // base64 expected
    if (!file) return res.status(400).json({ message: 'file required' });
    if (!masterKey) return res.status(400).json({ message: 'masterKey required' });

    const user = await User.findById(userId);
    if (!user) return res.status(401).json({ message: 'user not found' });

    const fileKey = crypto.randomBytes(32);

    // Encrypt file buffer with AES-256-GCM using fileKey
    const encryptedBase64 = cryptoService.encryptWithAesGcm(file.buffer, fileKey); // base64 string of iv|tag|ct
    const encryptedBuffer = Buffer.from(encryptedBase64, 'base64');

    // Prepare S3 key and upload
    const s3Key = `${userId}/${Date.now()}-${crypto.randomBytes(6).toString('hex')}-${file.originalname}.enc`;
    const putParams = {
      Bucket: bucketName,
      Key: s3Key,
      Body: encryptedBuffer,
    };
    await s3Client.send(new PutObjectCommand(putParams));

    // Save file metadata
    const fileDoc = new File({ owner: userId, originalFilename: file.originalname, storagePath: s3Key, fileSize: file.size });
    await fileDoc.save();

    // Encrypt fileKey with user's provided masterKey and save permission
    const masterKeyBuf = Buffer.from(masterKey, 'base64');
    const encryptedFileKey = cryptoService.encryptWithAesGcm(fileKey, masterKeyBuf);
    const perm = new Permission({ file: fileDoc._id, user: userId, encryptedFileKey, keyType: 'MASTER' });
    await perm.save();

    res.status(201).json({ id: fileDoc._id, originalFilename: fileDoc.originalFilename });
  } catch (err) {
    next(err);
  }
};

const listFiles = async (req, res, next) => {
  try {
    const myFiles = await File.find({ owner: req.userId }).select('-__v');
    res.json(myFiles);
  } catch (err) {
    next(err);
  }
};

const listSharedWithMe = async (req, res, next) => {
  try {
    const permissions = await Permission.find({ user: req.userId }).populate({ path: 'file', populate: { path: 'owner', select: 'username' } });
    const shared = permissions.map(p => ({ file: p.file, permissionId: p._id, keyType: p.keyType }));
    res.json(shared);
  } catch (err) {
    next(err);
  }
};

const downloadFile = async (req, res, next) => {
  try {
    const userId = req.userId;
    const { masterKey, privateKey } = req.body || {};
    const fileId = req.params.fileId;
    const perm = await Permission.findOne({ file: fileId, user: userId });
    if (!perm) return res.status(403).json({ message: 'no permission' });

    let plaintextFileKeyBuf;
    if (perm.keyType === 'MASTER') {
      if (!masterKey) return res.status(400).json({ message: 'masterKey required' });
      const masterKeyBuf = Buffer.from(masterKey, 'base64');
      plaintextFileKeyBuf = cryptoService.decryptWithAesGcm(perm.encryptedFileKey, masterKeyBuf);
    } else {
      if (!privateKey) return res.status(400).json({ message: 'privateKey required' });
      // RSA decrypt returns Buffer
      const pt = cryptoService.rsaDecrypt(perm.encryptedFileKey, privateKey);
      plaintextFileKeyBuf = Buffer.from(pt);
    }

    const fileDoc = await File.findById(fileId);
    if (!fileDoc) return res.status(404).json({ message: 'file not found' });

    // Get encrypted object from S3
    const getParams = { Bucket: bucketName, Key: fileDoc.storagePath };
    const getResp = await s3Client.send(new GetObjectCommand(getParams));

    // Convert S3 stream to Buffer
    const encryptedBuffer = await streamToBuffer(getResp.Body);

    // Decrypt
    const combinedB64 = encryptedBuffer.toString('base64');
    const plaintext = cryptoService.decryptWithAesGcm(combinedB64, plaintextFileKeyBuf);

    res.setHeader('Content-Disposition', `attachment; filename="${encodeURIComponent(fileDoc.originalFilename)}"`);
    res.setHeader('Content-Type', 'application/octet-stream');
    res.send(plaintext);
  } catch (err) {
    next(err);
  }
};

const deleteFile = async (req, res, next) => {
  try {
    const userId = req.userId;
    const fileId = req.params.fileId;
    const fileDoc = await File.findById(fileId);
    if (!fileDoc) return res.status(404).json({ message: 'not found' });
    if (fileDoc.owner.toString() !== userId) return res.status(403).json({ message: 'forbidden' });

    // delete permissions and file record
    await Permission.deleteMany({ file: fileId });
    await File.deleteOne({ _id: fileId });

    // delete object from S3
    try {
      await s3Client.send(new DeleteObjectCommand({ Bucket: bucketName, Key: fileDoc.storagePath }));
    } catch (e) {
      // ignore S3 delete errors for now
    }

    res.status(204).end();
  } catch (err) {
    next(err);
  }
};

const shareFile = async (req, res, next) => {
  try {
    const ownerId = req.userId;
    const { fileId, recipientUsername, masterKey } = req.body;
    if (!fileId || !recipientUsername || !masterKey) return res.status(400).json({ message: 'fileId, recipientUsername and masterKey required' });

    // find owner permission (MASTER)
    const ownerPerm = await Permission.findOne({ file: fileId, user: ownerId, keyType: 'MASTER' });
    if (!ownerPerm) return res.status(403).json({ message: 'owner has no MASTER permission for the file' });

    // decrypt fileKey with owner's masterKey
    const ownerMasterKeyBuf = Buffer.from(masterKey, 'base64');
    const plaintextFileKey = cryptoService.decryptWithAesGcm(ownerPerm.encryptedFileKey, ownerMasterKeyBuf);

    const recipient = await User.findOne({ username: recipientUsername });
    if (!recipient) return res.status(404).json({ message: 'recipient not found' });

    // encrypt fileKey with recipient's publicKey using RSA OAEP
    const rsaEncrypted = cryptoService.rsaEncrypt(plaintextFileKey, recipient.publicKey);

    const perm = new Permission({ file: fileId, user: recipient._id, encryptedFileKey: rsaEncrypted, keyType: 'RSA' });
    await perm.save();

    res.status(201).json({ message: 'shared' });
  } catch (err) {
    next(err);
  }
};

module.exports = { uploadFile, listFiles, listSharedWithMe, downloadFile, deleteFile, shareFile };
