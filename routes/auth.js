const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const nodemailer = require('nodemailer');
const PasswordResetToken = require('../models/PasswordResetToken');
const User = require('../models/User');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

// Verify OTP and set new password
router.post('/reset-password-otp', async (req, res) => {
  try {
    const { email, otp, newPassword } = req.body;
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ message: 'No user with that email' });

    const tokenDoc = await PasswordResetToken.findOne({ userId: user._id, token: otp });
    if (!tokenDoc || tokenDoc.expiresAt < new Date()) {
      return res.status(400).json({ message: 'Invalid or expired OTP' });
    }

    user.password = await bcrypt.hash(newPassword, 10);
    await user.save();
    await PasswordResetToken.deleteOne({ _id: tokenDoc._id });

    res.json({ message: 'Password reset successful' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});
// Forgot Password - Send OTP
router.post('/forgot-password', async (req, res) => {
  try {
    const { email } = req.body;
    console.log('Forgot password requested for:', email);
    const user = await User.findOne({ email });
    if (!user) {
      console.log('No user found with email:', email);
      return res.status(400).json({ message: 'No user with that email' });
    }

    // Remove any existing tokens for this user
    await PasswordResetToken.deleteMany({ userId: user._id });
    console.log('Old tokens deleted for user:', user._id);

    // Generate 6-digit OTP
    const otp = Math.floor(100000 + Math.random() * 900000).toString();
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000); // 10 minutes
    await PasswordResetToken.create({ userId: user._id, token: otp, expiresAt });
    console.log('OTP generated and saved:', otp);

    // Send OTP email using Hostinger SMTP
    const transporter = nodemailer.createTransport({
      host: 'smtp.hostinger.com',
      port: 465,
      secure: true,
      auth: {
        user: 'noreply@navostra.com',
        pass: process.env.EMAIL_PASS
      },
      logger: true,
      debug: true
    });
    if (!process.env.EMAIL_PASS) {
      console.error("EMAIL_PASS is not set in .env");
      return res.status(500).json({ error: "Email configuration error" });
    }

    await transporter.verify();
    console.log("SMTP connection verified");

    try {
      await transporter.sendMail({
        from: '"Navostra Support" <noreply@navostra.com>',
        to: user.email,
        subject: 'Your Navostra OTP',
        html: `<p>Your OTP for password reset is: <b>${otp}</b></p><p>This OTP is valid for 10 minutes.</p>`
      });
      console.log('OTP email sent to:', user.email);
    } catch (emailErr) {
      console.error('Error sending OTP email:', emailErr);
      return res.status(500).json({ error: 'Failed to send OTP email.' });
    }

    res.json({ message: 'OTP sent to your email address.' });
  } catch (err) {
    console.error('Forgot password error:', err);
    res.status(500).json({ error: err.message });
  }
});

// Reset Password
router.post('/reset-password/:token', async (req, res) => {
  try {
    const { token } = req.params;
    const { password } = req.body;
    const resetToken = await PasswordResetToken.findOne({ token });
    if (!resetToken || resetToken.expiresAt < new Date()) {
      return res.status(400).json({ message: 'Invalid or expired token' });
    }
    const user = await User.findById(resetToken.userId);
    if (!user) return res.status(400).json({ message: 'User not found' });
    user.password = await bcrypt.hash(password, 10);
    await user.save();
    await PasswordResetToken.deleteOne({ _id: resetToken._id });
    res.json({ message: 'Password reset successful' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});



// JWT auth middleware
const authMiddleware = (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) return res.status(401).json({ message: 'No token' });
  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.userId = decoded.id;
    next();
  } catch {
    res.status(401).json({ message: 'Invalid token' });
  }
};


// Register
router.post('/register', async (req, res) => {
  try {
    const {
      name,
      email,
      password,
      fatherName,
      motherName,
      address,
      contactNumber,
      schoolCollege,
      qualification,
      idProofNumber,
      idProofPhoto, // not used for now
      profilePhoto   // not used for now
    } = req.body

    const existingUser = await User.findOne({ email })
    if (existingUser) return res.status(400).json({ message: 'Email already exists' })

    const hashedPassword = await bcrypt.hash(password, 10)
    const newUser = new User({
      name,
      email,
      password: hashedPassword,
      fatherName,
      motherName,
      address,
      contactNumber,
      schoolCollege,
      qualification,
      idProofNumber,
      idProofPhoto: '', // not handled yet
      profilePhoto: ''  // not handled yet
    })
    await newUser.save()

    // Return the full user object (excluding password)
    const userToReturn = newUser.toObject();
    delete userToReturn.password;
    res.status(201).json({ message: 'User created', user: userToReturn })
  } catch (err) {
    res.status(500).json({ error: err.message })
  }
})

// Login
router.post('/login', async (req, res) => {
  try {
    const { email, password } = req.body
    const user = await User.findOne({ email })
    if (!user) return res.status(400).json({ message: 'Invalid email' })


    const isMatch = await bcrypt.compare(password, user.password)
    if (!isMatch) return res.status(400).json({ message: 'Invalid password' })

    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET)
    // Exclude password from user object and return all fields
    const userToReturn = user.toObject();
    delete userToReturn.password;
    // Optionally, convert _id to id for consistency
    userToReturn.id = userToReturn._id;
    delete userToReturn._id;
    res.json({ token, user: userToReturn });
  } catch (err) {
    res.status(500).json({ error: err.message })
  }
});


// Update profile route
router.patch('/profile', authMiddleware, async (req, res) => {
  try {
    const update = { ...req.body };
    delete update.email; // Prevent email change
    const user = await User.findByIdAndUpdate(req.userId, update, { new: true });
    if (!user) return res.status(404).json({ message: 'User not found' });
    const userToReturn = user.toObject();
    delete userToReturn.password;
    userToReturn.id = userToReturn._id;
    delete userToReturn._id;
    res.json({ user: userToReturn });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
