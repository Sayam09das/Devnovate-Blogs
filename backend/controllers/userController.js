const User = require('../models/userModel');
const sendEmail = require('../utils/sendEmail');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const { body, validationResult } = require('express-validator');
const rateLimit = require('express-rate-limit');
require('dotenv').config();

// ===== HELPER: Generate Secure 6-digit OTP =====
const generateOtp = () => crypto.randomInt(100000, 999999).toString();

// ===== RATE LIMITERS =====
const registerLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 min
    max: 3,
    message: 'Too many registration attempts. Please try again later.'
});

const verifyLimiter = rateLimit({
    windowMs: 10 * 60 * 1000, // 10 min
    max: 5,
    message: 'Too many OTP attempts. Please try again later.'
});

// ===== REGISTER USER =====
exports.registerUser = [
    registerLimiter,
    body('name').trim().isLength({ min: 3 }).withMessage('Name must be at least 3 characters'),
    body('email').isEmail().normalizeEmail().withMessage('Valid email required'),
    body('password')
        .isLength({ min: 12 })
        .withMessage('Password must be at least 12 characters')
        .matches(/[A-Z]/).withMessage('Password must contain at least 1 uppercase letter')
        .matches(/[0-9]/).withMessage('Password must contain at least 1 number')
        .matches(/[\W]/).withMessage('Password must contain at least 1 special character'),

    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({ errors: errors.array() });
        }

        const { name, email, password } = req.body;

        try {
            const existing = await User.findOne({ email });
            if (existing) {
                return res.status(409).json({ message: 'Email already registered' });
            }

            const hashedPassword = await bcrypt.hash(password, 12);

            // Generate token & OTP
            const verificationToken = crypto.randomBytes(40).toString('hex');
            const verificationTokenExpires = Date.now() + 10 * 60 * 1000;
            const otp = generateOtp();
            const hashedOtp = await bcrypt.hash(otp, 12);
            const otpExpires = Date.now() + 10 * 60 * 1000;

            const newUser = new User({
                name,
                email,
                password: hashedPassword,
                emailVerificationToken: verificationToken,
                verificationTokenExpires,
                otp: hashedOtp,
                otpExpires,
                isVerified: false
            });

            await newUser.save();

            const verifyLink = `${process.env.CLIENT_URL}/email-verify/${verificationToken}`;
            const subject = `AlphaCodeX - Email Verification`;
            const text = `
Hello ${name},

Welcome to AlphaCodeX! Please verify your email.

Verification Link: ${verifyLink}  
One-Time Passcode (OTP): ${otp}  

Both are valid for 10 minutes.

If you didn’t sign up for AlphaCodeX, ignore this email.
            `;
            const html = `
<div style="font-family: Arial, sans-serif; max-width: 600px; margin: auto; padding: 20px; border: 1px solid #ddd;">
    <h2 style="color: #4CAF50;">Welcome to AlphaCodeX, ${name}!</h2>
    <p>We're excited to have you on board. Please verify your email to activate your account.</p>
    <a href="${verifyLink}" 
       style="background-color: #4CAF50; color: white; padding: 10px 20px; 
              text-decoration: none; border-radius: 5px; display: inline-block;">
       Verify Email
    </a>
    <p>Or use this OTP: <strong>${otp}</strong></p>
    <p style="font-size: 12px; color: gray;">This link and OTP will expire in 10 minutes.</p>
</div>
            `;

            await sendEmail(email, subject, text, html);

            res.status(201).json({
                message: `Registration successful. Check your email for verification link and OTP.`
            });
        } catch (err) {
            console.error(err);
            res.status(500).json({ message: 'Server error' });
        }
    }
];



// ===== LOGIN USER =====
exports.loginUser = [
    body('emailOrName').notEmpty().withMessage('Email or Name is required'),
    body('password').notEmpty().withMessage('Password is required'),

    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({ errors: errors.array() });
        }

        const { emailOrName, password } = req.body;

        try {
            // Only check User model
            const user = await User.findOne({
                $or: [
                    { email: emailOrName.toLowerCase() },
                    { name: emailOrName }
                ]
            });

            if (!user) {
                return res.status(401).json({ message: 'Invalid credentials' });
            }

            if (!user.isVerified) {
                return res.status(401).json({ message: 'Please verify your email first' });
            }

            const isPasswordValid = await bcrypt.compare(password, user.password);
            if (!isPasswordValid) {
                return res.status(401).json({ message: 'Invalid credentials' });
            }

            // Create JWT without role
            const authToken = jwt.sign(
                { id: user._id, email: user.email, name: user.name },
                process.env.JWT_SECRET,
                { expiresIn: '24h' }
            );

            res.cookie('authToken', authToken, {
                httpOnly: true,
                secure: process.env.NODE_ENV === 'production',
                sameSite: 'Strict',
                maxAge: 24 * 60 * 60 * 1000
            });

            res.status(200).json({
                message: 'Login successful',
                user: {
                    id: user._id,
                    name: user.name,
                    email: user.email
                },
                token: authToken
            });
        } catch (err) {
            console.error(err);
            res.status(500).json({ message: 'Server error' });
        }
    }
];



// ===== VERIFY EMAIL WITH TOKEN + OTP =====
exports.verifyEmailOtp = [
    verifyLimiter,
    body('token').notEmpty().withMessage('Verification token is required'),
    body('otp').isLength({ min: 6, max: 6 }).withMessage('OTP must be 6 digits'),

    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({ errors: errors.array() });
        }

        const { token, otp } = req.body;

        try {
            // Check both User and Admin models for verification
            let user = await User.findOne({ emailVerificationToken: token });
            if (!user) {
                user = await Admin.findOne({ emailVerificationToken: token });
            }
            if (!user) {
                return res.status(400).json({ message: 'Invalid or expired verification link' });
            }

            if (user.isVerified) {
                return res.status(400).json({ message: 'Account already verified' });
            }

            if (Date.now() > user.verificationTokenExpires) {
                return res.status(400).json({ message: 'Verification link expired' });
            }

            if (Date.now() > user.otpExpires) {
                return res.status(400).json({ message: 'OTP has expired. Please request a new verification.' });
            }

            const isOtpValid = await bcrypt.compare(otp, user.otp);
            if (!isOtpValid) {
                return res.status(400).json({ message: 'Invalid OTP' });
            }

            // Mark as verified
            user.isVerified = true;
            user.emailVerificationToken = null;
            user.verificationTokenExpires = null;
            user.otp = null;
            user.otpExpires = null;
            await user.save();

            // Auto-login after verification with role included
            const authToken = jwt.sign(
                { id: user._id, email: user.email, name: user.name, role: user.role },
                process.env.JWT_SECRET,
                { expiresIn: '1h' }
            );

            res.cookie('authToken', authToken, {
                httpOnly: true,
                secure: process.env.NODE_ENV === 'production',
                sameSite: 'Strict',
                maxAge: 3600000
            });

            res.status(200).json({
                message: 'Email verified successfully',
                token: authToken,
                user: {
                    id: user._id,
                    name: user.name,
                    email: user.email,
                    role: user.role
                }
            });
        } catch (err) {
            console.error(err);
            res.status(500).json({ message: 'Server error' });
        }
    }
];





// ===== LOGOUT USER =====
exports.logoutUser = async (req, res) => {
    try {
        res.clearCookie('authToken');
        res.status(200).json({ message: 'Logout successful' });
    } catch (err) {
        console.error(err);
        res.status(500).json({ message: 'Server error' });
    }
};

// ===== FORGOT PASSWORD =====
exports.forgotPassword = [
    body('email').isEmail().normalizeEmail().withMessage('Valid email required'),

    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) 
            return res.status(400).json({ errors: errors.array() });

        const { email } = req.body;

        try {
            // Only check User model
            const user = await User.findOne({ email });
            if (!user) {
                return res.status(404).json({
                    message: 'If an account with that email exists, a reset link will be sent'
                });
            }

            // Generate reset token & OTP
            const resetToken = crypto.randomBytes(40).toString('hex');
            const otp = generateOtp();
            const hashedOtp = await bcrypt.hash(otp, 12);
            const otpExpires = Date.now() + 10 * 60 * 1000; // 10 min expiry

            user.resetPasswordToken = resetToken;
            user.otp = hashedOtp;
            user.otpExpires = otpExpires;
            await user.save();

            const resetLink = `${process.env.CLIENT_URL}/reset-password/${resetToken}`;

            const subject = `AlphaCodeX - Password Reset`;
            const text = `
Hello ${user.name},

You requested a password reset for your AlphaCodeX account.

Reset Link: ${resetLink}
One-Time Passcode (OTP): ${otp}
Note: Both are valid for the next 10 minutes.

If you didn't request this reset, please ignore this email.

Securely yours,
The AlphaCodeX Security Team
${process.env.CLIENT_URL}
            `;

            const html = `
<div style="font-family: Arial, sans-serif; max-width: 600px; margin: auto; padding: 20px; border: 1px solid #ddd;">
    <h2 style="color: #FF6B6B;">Password Reset Request</h2>
    <p>Hello ${user.name},</p>
    <p>You requested a password reset for your AlphaCodeX account.</p>
    <a href="${resetLink}" 
       style="background-color: #FF6B6B; color: white; padding: 10px 20px; 
              text-decoration: none; border-radius: 5px; display: inline-block;">
       Reset Password
    </a>
    <p>Or use this OTP: <strong>${otp}</strong></p>
    <p style="font-size: 12px; color: gray;">This link and OTP will expire in 10 minutes.</p>
    <p>If you didn't request this reset, please ignore this email.</p>
</div>
            `;

            await sendEmail(email, subject, text, html);

            res.status(200).json({
                message: 'If an account with that email exists, a reset link will be sent'
            });
        } catch (err) {
            console.error(err);
            res.status(500).json({ message: 'Server error' });
        }
    }
];


// ===== VERIFY OTP FOR PASSWORD RESET =====
exports.verifyOtp = [
    verifyLimiter,
    body('token').notEmpty().withMessage('Reset token is required'),
    body('otp').isLength({ min: 6, max: 6 }).withMessage('OTP must be 6 digits'),

    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) 
            return res.status(400).json({ errors: errors.array() });

        const { token, otp } = req.body;

        try {
            // Find user by reset token
            const user = await User.findOne({ resetPasswordToken: token });
            if (!user) 
                return res.status(400).json({ message: 'Invalid or expired reset link' });

            // Check OTP expiry
            if (!user.otp || Date.now() > user.otpExpires) {
                return res.status(400).json({ message: 'OTP has expired. Please request a new OTP.' });
            }

            // Compare OTP
            const isOtpValid = await bcrypt.compare(otp, user.otp);
            if (!isOtpValid) 
                return res.status(400).json({ message: 'Invalid OTP' });

            res.status(200).json({
                message: 'OTP verified successfully',
                user: {
                    id: user._id,
                    name: user.name,
                    email: user.email,
                    token: user.resetPasswordToken // send token so client can use it to reset password
                }
            });
        } catch (err) {
            console.error(err);
            res.status(500).json({ message: 'Server error' });
        }
    }
];


// ===== RESET PASSWORD =====
exports.resetPassword = [
    body('token').notEmpty().withMessage('Reset token is required'),
    body('password')
        .isLength({ min: 12 })
        .withMessage('Password must be at least 12 characters')
        .matches(/[A-Z]/).withMessage('Password must contain at least 1 uppercase letter')
        .matches(/[0-9]/).withMessage('Password must contain at least 1 number')
        .matches(/[\W]/).withMessage('Password must contain at least 1 special character'),

    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) 
            return res.status(400).json({ errors: errors.array() });

        const { token, password } = req.body;

        try {
            // Only check User model
            const user = await User.findOne({ resetPasswordToken: token });
            if (!user) 
                return res.status(400).json({ message: 'Invalid or expired reset link' });

            const hashedPassword = await bcrypt.hash(password, 12);
            user.password = hashedPassword;
            user.resetPasswordToken = null;
            user.otp = null;
            user.otpExpires = null;
            await user.save();

            res.status(200).json({ message: 'Password reset successfully' });
        } catch (err) {
            console.error(err);
            res.status(500).json({ message: 'Server error' });
        }
    }
];



// ===== RESEND OTP =====
exports.resendOtp = [
    body('email').isEmail().normalizeEmail().withMessage('Valid email required'),

    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) 
            return res.status(400).json({ errors: errors.array() });

        const { email } = req.body;

        try {
            const user = await User.findOne({ email });
            if (!user) 
                return res.status(404).json({ message: 'User not found' });

            if (!user.resetPasswordToken) {
                return res.status(400).json({ message: 'No password reset request found. Please request a reset first.' });
            }

            // Generate new OTP, keep same reset token
            const otp = generateOtp();
            const hashedOtp = await bcrypt.hash(otp, 12);
            const otpExpires = Date.now() + 10 * 60 * 1000; // 10 min

            user.otp = hashedOtp;
            user.otpExpires = otpExpires;
            await user.save();

            const subject = `AlphaCodeX - New OTP`;
            const text = `
Hello ${user.name},

You requested a new OTP for your AlphaCodeX account.

New One-Time Passcode (OTP): ${otp}
Note: This OTP is valid for the next 10 minutes.

If you didn't request this, please ignore this email.

Securely yours,
The AlphaCodeX Security Team
${process.env.CLIENT_URL}
            `;

            const html = `
<div style="font-family: Arial, sans-serif; max-width: 600px; margin: auto; padding: 20px; border: 1px solid #ddd;">
    <h2 style="color: #4CAF50;">New OTP Request</h2>
    <p>Hello ${user.name},</p>
    <p>You requested a new OTP for your AlphaCodeX account.</p>
    <div style="background-color: #f5f5f5; padding: 15px; border-radius: 5px; text-align: center; margin: 20px 0;">
        <p style="margin: 0; font-size: 18px;">Your New OTP:</p>
        <h1 style="margin: 10px 0; color: #4CAF50; font-size: 32px; letter-spacing: 5px;">${otp}</h1>
    </div>
    <p style="font-size: 12px; color: gray;">This OTP is valid for the next 10 minutes.</p>
    <p>If you didn't request this, please ignore this email.</p>
</div>
            `;

            await sendEmail(email, subject, text, html);

            res.status(200).json({
                message: 'New OTP sent successfully',
                token: user.resetPasswordToken, // send the same token
                otp
            });
        } catch (err) {
            console.error(err);
            res.status(500).json({ message: 'Server error' });
        }
    }
];


// ===== GET CURRENT USER =====
exports.getCurrentUser = async (req, res) => {
    try {
        // Only check User model
        const user = await User.findById(req.userId).select('name email createdAt');
        if (!user) return res.status(404).json({ message: 'User not found' });

        const avatar = user.name
            .split(' ')
            .map(word => word[0])
            .join('')
            .toUpperCase();

        res.status(200).json({
            user: {
                name: user.name,
                email: user.email,
                avatar,
                joinDate: new Date(user.createdAt).toLocaleString('default', {
                    month: 'long',
                    year: 'numeric'
                })
            }
        });
    } catch (err) {
        res.status(500).json({ message: 'Server error' });
    }
};

// ===== CHECK USER DASHBOARD =====
exports.checkUserDashboard = async (req, res) => {
    try {
        // Only check User model
        const user = await User.findById(req.userId).select('name email');
        if (!user) return res.status(404).json({ message: 'User not found' });

        res.status(200).json({
            message: 'User Dashboard',
            user: {
                name: user.name,
                email: user.email
            },
            dashboard: 'user'
        });
    } catch (err) {
        console.error(err);
        res.status(500).json({ message: 'Server error' });
    }
};
