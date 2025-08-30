const jwt = require('jsonwebtoken');
const User = require('../models/userModel');
const Admin = require('../models/adminModel');

exports.authenticateToken = () => {
    return async (req, res, next) => {
        try {
            let token = req.cookies.authToken;

            // Check Authorization header
            if (!token && req.headers.authorization?.startsWith("Bearer ")) {
                token = req.headers.authorization.split(" ")[1];
            }

            if (!token) return res.status(401).json({ message: 'No token provided' });

            // Verify JWT
            const decoded = jwt.verify(token, process.env.JWT_SECRET);
            const userId = decoded.id;

            // Check in User collection
            const user = await User.findById(userId).select('-password');
            if (user) {
                req.userId = user._id;
                req.user = user;
                req.role = 'user';
                return next();
            }

            // Check in Admin collection
            const admin = await Admin.findById(userId).select('-password');
            if (admin) {
                req.userId = admin._id;
                req.user = admin;
                req.role = 'admin';
                return next();
            }

            return res.status(403).json({ message: 'Token valid but user/admin not found' });

        } catch (err) {
            console.error(err);
            return res.status(403).json({ message: 'Invalid or expired token' });
        }
    };
};
