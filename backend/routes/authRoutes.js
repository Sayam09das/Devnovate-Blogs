const express = require('express');
const router = express.Router();
const {
    registerUser,
    loginUser,
    logoutUser,
    forgotPassword,
    verifyOtp,
    resetPassword,
    resendOtp,
    getCurrentUser,
    verifyEmailOtp
} = require('../controllers/userController');

const { authenticateToken } = require('../middlewares/authMiddleware');

// ===== USER ROUTES =====
router.post('/register', registerUser);
router.post('/login', loginUser);
router.post('/logout', authenticateToken('user'), logoutUser);
router.post('/forgot-password', forgotPassword);
router.post('/verify-otp', verifyOtp);
router.post('/reset-password', resetPassword);
router.post('/resend-otp', resendOtp);
router.post('/email-verify', verifyEmailOtp);
router.get('/me', authenticateToken('user'), getCurrentUser);

// Example protected user route
router.get('/protected', authenticateToken('user'), (req, res) => {
    res.json({ message: 'This is a protected user route', user: req.user });
});

module.exports = router;
