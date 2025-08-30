const mongoose = require('mongoose');

const userSchema = new mongoose.Schema({
    name: { type: String, required: true, trim: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    password: { type: String, required: true },
    isVerified: { type: Boolean, default: false },
    emailVerificationToken: { type: String },
    verificationTokenExpires: { type: Date, index: { expires: '0s' } },
    resetPasswordToken: { type: String },
    otp: { type: String },
    otpExpires: { type: Date },
    resetVerified: { type: Boolean, default: false },
    loginAttempts: { type: Number, default: 0 },
    lockUntil: { type: Date },
}, { timestamps: true });

const User = mongoose.model('User', userSchema, 'users');

module.exports = User;
