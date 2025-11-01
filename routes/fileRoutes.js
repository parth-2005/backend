const express = require('express');
const multer = require('multer');
const router = express.Router();
const fileController = require('../controllers/fileController');
const { authMiddleware } = require('../middleware/authMiddleware');

// Configure multer to use memory storage so uploaded files are available as buffers
const storage = multer.memoryStorage();
const upload = multer({ storage });

router.get('/', authMiddleware, fileController.listFiles);
router.get('/shared-with-me', authMiddleware, fileController.listSharedWithMe);
// Use upload.single at the route level so the controller receives req.file.buffer
router.post('/upload', authMiddleware, upload.single('file'), fileController.uploadFile);
router.post('/download/:fileId', authMiddleware, fileController.downloadFile);
router.delete('/:fileId', authMiddleware, fileController.deleteFile);
router.post('/share', authMiddleware, fileController.shareFile);

module.exports = router;
