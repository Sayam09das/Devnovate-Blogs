const express = require('express');
const router = express.Router();
const {
    registerAdmin,
    loginAdmin,
    logoutAdmin,
    adminForgotPassword,
    verifyAdminOtp,
    resetAdminPassword,
    resendAdminOtp,
    getCurrentAdmin,
    verifyAdminEmailOtp
} = require('../controllers/adminController');

const { authenticateToken } = require('../middlewares/authMiddleware');

// ===== ADMIN ROUTES =====
// Spread arrays where needed
router.post('/register', ...registerAdmin);
router.post('/login', ...loginAdmin);
router.post('/logout', authenticateToken('admin'), logoutAdmin);
router.post('/forgot-password', ...adminForgotPassword);
router.post('/verify-otp', ...verifyAdminOtp);
router.post('/reset-password', ...resetAdminPassword);
router.post('/resend-otp', ...resendAdminOtp);
router.post('/email-verify', ...verifyAdminEmailOtp);
router.get('/me', authenticateToken('admin'), getCurrentAdmin);

// Example protected admin route
router.get('/protected', authenticateToken('admin'), (req, res) => {
    res.json({ message: 'This is a protected admin route', admin: req.user });
});

module.exports = router;
