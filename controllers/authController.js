const User = require('../models/user');
const ErrorHandler = require('../utils/errorHandler');
const catchAsyncErrors = require('../middlewares/catchAsyncErrors');
const sendToken = require('../utils/jwtToken');
const admin = require('../config/firebase-admin'); // for Firebase verification

// Register a user => /api/v1/register
exports.registerUser = catchAsyncErrors(async (req, res, next) => {
    const { name, email, password } = req.body;

    const user = await User.create({
        name,
        email,
        password,
        avatar: {
            public_id: 'default_avatar',
            url: '/images/default-avatar.png'
        }
    });

    sendToken(user, 200, res);
});

// Login user => /api/v1/login
exports.loginUser = catchAsyncErrors(async (req, res, next) => {
    const { email, password } = req.body;

    // Check if email and password entered by user
    if (!email || !password) {
        return next(new ErrorHandler('Please enter email & password', 400));
    }

    // Finding user in database
    const user = await User.findOne({ email }).select('+password');

    if (!user) {
        return next(new ErrorHandler('Invalid Email or Password', 401));
    }

    // Check if password is correct
    const isPasswordMatched = await user.comparePassword(password);

    if (!isPasswordMatched) {
        return next(new ErrorHandler('Invalid Email or Password', 401));
    }

    sendToken(user, 200, res);
});

// Social Login (Google/Facebook) => /api/v1/social-login
exports.socialLogin = catchAsyncErrors(async (req, res, next) => {
    const { provider, idToken, email, name, avatar } = req.body;

    try {
        // Verify Firebase ID token
        let decodedToken;
        try {
            decodedToken = await admin.auth().verifyIdToken(idToken);
        } catch (error) {
            return next(new ErrorHandler('Invalid authentication token', 401));
        }

        // Check if user exists
        let user = await User.findOne({ email: decodedToken.email || email });

        if (!user) {
            // Create new user
            user = await User.create({
                name: decodedToken.name || name,
                email: decodedToken.email || email,
                password: Math.random().toString(36).slice(-8), // Random password
                avatar: {
                    public_id: `${provider}_${decodedToken.uid}`,
                    url: decodedToken.picture || avatar || '/images/default-avatar.png'
                },
                authProvider: provider
            });
        } else {
            // Update user info if needed
            if (avatar && user.avatar.url !== avatar) {
                user.avatar.url = avatar;
                await user.save();
            }
        }

        sendToken(user, 200, res);
    } catch (error) {
        return next(new ErrorHandler('Social login failed', 500));
    }
});

// Logout user => /api/v1/logout
exports.logout = catchAsyncErrors(async (req, res, next) => {
    res.cookie('token', null, {
        expires: new Date(Date.now()),
        httpOnly: true
    });

    res.status(200).json({
        success: true,
        message: 'Logged out'
    });
});
