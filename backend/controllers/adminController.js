const Admin = require('../models/adminModel');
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


// ===== REGISTER ADMIN =====
exports.registerAdmin = [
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
        if (!errors.isEmpty()) 
            return res.status(400).json({ errors: errors.array() });

        const { name, email, password } = req.body;

        try {
            const existing = await Admin.findOne({ email });
            if (existing) 
                return res.status(409).json({ message: 'Email already registered' });

            const hashedPassword = await bcrypt.hash(password, 12);

            // Generate token & OTP
            const verificationToken = crypto.randomBytes(40).toString('hex');
            const verificationTokenExpires = Date.now() + 10 * 60 * 1000;
            const otp = generateOtp();
            const hashedOtp = await bcrypt.hash(otp, 12);
            const otpExpires = Date.now() + 10 * 60 * 1000;

            const newAdmin = new Admin({
                name,
                email,
                password: hashedPassword,
                emailVerificationToken: verificationToken,
                verificationTokenExpires,
                otp: hashedOtp,
                otpExpires,
                isVerified: false
            });

            await newAdmin.save();

            const verifyLink = `${process.env.CLIENT_URL}/email-verify/${verificationToken}`;
            const subject = `AlphaCodeX - Admin Email Verification`;
            const text = `
Hello ${name},

Welcome to AlphaCodeX Admin Panel! Please verify your email.

Verification Link: ${verifyLink}  
One-Time Passcode (OTP): ${otp}  

Both are valid for 10 minutes.

If you didn’t sign up for AlphaCodeX Admin, ignore this email.
            `;

            const html = `
<div style="font-family: Arial, sans-serif; max-width: 600px; margin: auto; padding: 20px; border: 1px solid #ddd;">
    <h2 style="color: #FF6B6B;">Welcome to AlphaCodeX Admin, ${name}!</h2>
    <p>Please verify your email to activate your admin account.</p>
    <a href="${verifyLink}" 
       style="background-color: #FF6B6B; color: white; padding: 10px 20px; 
              text-decoration: none; border-radius: 5px; display: inline-block;">
       Verify Email
    </a>
    <p>Or use this OTP: <strong>${otp}</strong></p>
    <p style="font-size: 12px; color: gray;">This link and OTP will expire in 10 minutes.</p>
</div>
            `;

            await sendEmail(email, subject, text, html);

            res.status(201).json({
                message: `Admin registration successful. Check your email for verification link and OTP.`
            });
        } catch (err) {
            console.error(err);
            res.status(500).json({ message: 'Server error' });
        }
    }
];




// ===== LOGIN ADMIN =====
exports.loginAdmin = [
    body('emailOrName').notEmpty().withMessage('Email or Name is required'),
    body('password').notEmpty().withMessage('Password is required'),

    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) {
            return res.status(400).json({ errors: errors.array() });
        }

        const { emailOrName, password } = req.body;

        try {
            // Only check Admin model
            const admin = await Admin.findOne({
                $or: [
                    { email: emailOrName.toLowerCase() },
                    { name: emailOrName }
                ]
            });

            if (!admin) {
                return res.status(401).json({ message: 'Invalid credentials' });
            }

            if (!admin.isVerified) {
                return res.status(401).json({ message: 'Please verify your email first' });
            }

            const isPasswordValid = await bcrypt.compare(password, admin.password);
            if (!isPasswordValid) {
                return res.status(401).json({ message: 'Invalid credentials' });
            }

            // Create JWT without role
            const authToken = jwt.sign(
                { id: admin._id, email: admin.email, name: admin.name },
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
                message: 'Admin login successful',
                admin: {
                    id: admin._id,
                    name: admin.name,
                    email: admin.email
                },
                token: authToken
            });
        } catch (err) {
            console.error(err);
            res.status(500).json({ message: 'Server error' });
        }
    }
];



// ===== VERIFY ADMIN EMAIL WITH TOKEN + OTP =====
exports.verifyAdminEmailOtp = [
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
            // Only check Admin model
            const admin = await Admin.findOne({ emailVerificationToken: token });
            if (!admin) return res.status(400).json({ message: 'Invalid or expired verification link' });

            if (admin.isVerified) return res.status(400).json({ message: 'Account already verified' });
            if (Date.now() > admin.verificationTokenExpires) return res.status(400).json({ message: 'Verification link expired' });
            if (Date.now() > admin.otpExpires) return res.status(400).json({ message: 'OTP has expired. Please request a new verification.' });

            const isOtpValid = await bcrypt.compare(otp, admin.otp);
            if (!isOtpValid) return res.status(400).json({ message: 'Invalid OTP' });

            // Mark as verified
            admin.isVerified = true;
            admin.emailVerificationToken = null;
            admin.verificationTokenExpires = null;
            admin.otp = null;
            admin.otpExpires = null;
            await admin.save();

            // Auto-login after verification
            const authToken = jwt.sign(
                { id: admin._id, email: admin.email, name: admin.name },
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
                message: 'Admin email verified successfully',
                token: authToken,
                admin: {
                    id: admin._id,
                    name: admin.name,
                    email: admin.email
                }
            });
        } catch (err) {
            console.error(err);
            res.status(500).json({ message: 'Server error' });
        }
    }
];

// ===== LOGOUT ADMIN =====
exports.logoutAdmin = async (req, res) => {
    try {
        res.clearCookie('authToken');
        res.status(200).json({ message: 'Admin logout successful' });
    } catch (err) {
        console.error(err);
        res.status(500).json({ message: 'Server error' });
    }
};

// ===== FORGOT PASSWORD (ADMIN) =====
exports.adminForgotPassword = [
    body('email').isEmail().normalizeEmail().withMessage('Valid email required'),

    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) 
            return res.status(400).json({ errors: errors.array() });

        const { email } = req.body;

        try {
            // Only check Admin model
            const admin = await Admin.findOne({ email });
            if (!admin) return res.status(404).json({
                message: 'If an account with that email exists, a reset link will be sent'
            });

            // Generate reset token & OTP
            const resetToken = crypto.randomBytes(40).toString('hex');
            const otp = generateOtp();
            const hashedOtp = await bcrypt.hash(otp, 12);
            const otpExpires = Date.now() + 10 * 60 * 1000; // 10 min expiry

            admin.resetPasswordToken = resetToken;
            admin.otp = hashedOtp;
            admin.otpExpires = otpExpires;
            await admin.save();

            const resetLink = `${process.env.CLIENT_URL}/admin/reset-password/${resetToken}`;

            const subject = `AlphaCodeX - Admin Password Reset`;
            const text = `
Hello ${admin.name},

You requested a password reset for your AlphaCodeX Admin account.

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
    <h2 style="color: #FF6B6B;">Admin Password Reset Request</h2>
    <p>Hello ${admin.name},</p>
    <p>You requested a password reset for your AlphaCodeX Admin account.</p>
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


// ===== VERIFY OTP FOR ADMIN PASSWORD RESET =====
exports.verifyAdminOtp = [
    verifyLimiter,
    body('token').notEmpty().withMessage('Reset token is required'),
    body('otp').isLength({ min: 6, max: 6 }).withMessage('OTP must be 6 digits'),

    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) 
            return res.status(400).json({ errors: errors.array() });

        const { token, otp } = req.body;

        try {
            // Find admin by reset token
            const admin = await Admin.findOne({ resetPasswordToken: token });
            if (!admin) 
                return res.status(400).json({ message: 'Invalid or expired reset link' });

            // Check OTP expiry
            if (!admin.otp || Date.now() > admin.otpExpires) {
                return res.status(400).json({ message: 'OTP has expired. Please request a new OTP.' });
            }

            // Compare OTP
            const isOtpValid = await bcrypt.compare(otp, admin.otp);
            if (!isOtpValid) 
                return res.status(400).json({ message: 'Invalid OTP' });

            res.status(200).json({
                message: 'OTP verified successfully',
                admin: {
                    id: admin._id,
                    name: admin.name,
                    email: admin.email,
                    token: admin.resetPasswordToken // send token to use in password reset
                }
            });
        } catch (err) {
            console.error(err);
            res.status(500).json({ message: 'Server error' });
        }
    }
];


// ===== RESET ADMIN PASSWORD =====
exports.resetAdminPassword = [
    body('token').notEmpty().withMessage('Reset token is required'),
    body('password')
        .isLength({ min: 12 }).withMessage('Password must be at least 12 characters')
        .matches(/[A-Z]/).withMessage('Password must contain at least 1 uppercase letter')
        .matches(/[0-9]/).withMessage('Password must contain at least 1 number')
        .matches(/[\W]/).withMessage('Password must contain at least 1 special character'),

    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) 
            return res.status(400).json({ errors: errors.array() });

        const { token, password } = req.body;

        try {
            // Only check Admin model
            const admin = await Admin.findOne({ resetPasswordToken: token });
            if (!admin) 
                return res.status(400).json({ message: 'Invalid or expired reset link' });

            const hashedPassword = await bcrypt.hash(password, 12);
            admin.password = hashedPassword;
            admin.resetPasswordToken = null;
            admin.otp = null;
            admin.otpExpires = null;
            await admin.save();

            res.status(200).json({ message: 'Admin password reset successfully' });
        } catch (err) {
            console.error(err);
            res.status(500).json({ message: 'Server error' });
        }
    }
];

// ===== RESEND ADMIN OTP =====
exports.resendAdminOtp = [
    body('email').isEmail().normalizeEmail().withMessage('Valid email required'),

    async (req, res) => {
        const errors = validationResult(req);
        if (!errors.isEmpty()) 
            return res.status(400).json({ errors: errors.array() });

        const { email } = req.body;

        try {
            const admin = await Admin.findOne({ email });
            if (!admin) 
                return res.status(404).json({ message: 'Admin not found' });

            if (!admin.resetPasswordToken) {
                return res.status(400).json({ message: 'No password reset request found. Please request a reset first.' });
            }

            // Generate new OTP, keep same reset token
            const otp = generateOtp();
            const hashedOtp = await bcrypt.hash(otp, 12);
            const otpExpires = Date.now() + 10 * 60 * 1000; // 10 min

            admin.otp = hashedOtp;
            admin.otpExpires = otpExpires;
            await admin.save();

            const subject = `AlphaCodeX - New Admin OTP`;
            const text = `
Hello ${admin.name},

You requested a new OTP for your AlphaCodeX Admin account.

New One-Time Passcode (OTP): ${otp}
Valid for 10 minutes.

If you didn't request this, please ignore this email.

Securely,
AlphaCodeX Security Team
${process.env.CLIENT_URL}
            `;

            const html = `
<div style="font-family: Arial, sans-serif; max-width: 600px; margin: auto; padding: 20px; border: 1px solid #ddd;">
    <h2 style="color: #4CAF50;">New OTP Request</h2>
    <p>Hello ${admin.name},</p>
    <p>You requested a new OTP for your AlphaCodeX Admin account.</p>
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
                token: admin.resetPasswordToken, // return same token for client
                otp
            });
        } catch (err) {
            console.error(err);
            res.status(500).json({ message: 'Server error' });
        }
    }
];


// ===== GET CURRENT ADMIN =====
exports.getCurrentAdmin = async (req, res) => {
    try {
        const admin = await Admin.findById(req.userId).select('name email createdAt');
        if (!admin) return res.status(404).json({ message: 'Admin not found' });

        const avatar = admin.name
            .split(' ')
            .map(word => word[0])
            .join('')
            .toUpperCase();

        res.status(200).json({
            admin: {
                name: admin.name,
                email: admin.email,
                avatar,
                joinDate: new Date(admin.createdAt).toLocaleString('default', {
                    month: 'long',
                    year: 'numeric'
                })
            }
        });
    } catch (err) {
        res.status(500).json({ message: 'Server error' });
    }
};

// ===== CHECK ADMIN DASHBOARD =====
exports.checkAdminDashboard = async (req, res) => {
    try {
        const admin = await Admin.findById(req.userId).select('name email');
        if (!admin) return res.status(404).json({ message: 'Admin not found' });

        res.status(200).json({
            message: 'Admin Dashboard',
            admin: {
                name: admin.name,
                email: admin.email
            },
            dashboard: 'admin'
        });
    } catch (err) {
        console.error(err);
        res.status(500).json({ message: 'Server error' });
    }
};
