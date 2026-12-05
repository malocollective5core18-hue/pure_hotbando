const express = require('express');
const router = express.Router();
const partnerController = require('../controllers/partnerController');
const { authRateLimit } = require('../middleware/security');

router.post('/register', authRateLimit, (req, res) => partnerController.register(req, res));

module.exports = router;
