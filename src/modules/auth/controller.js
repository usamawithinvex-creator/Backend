import service from './service.js';
import { User, RefreshToken } from './model.js';
import jwt from 'jsonwebtoken';
import { sendResponse, sendError } from '../../utils/response.js';
import { HTTP } from '../../constants/index.js';
import Joi from 'joi';
import crypto from 'crypto';


export const register = async (req, res) => {
  try {
    const { email, password } = req.body;
    // Check if user already exists before proceeding
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      res.clearCookie('refreshToken');
      return sendError(res, HTTP.BAD_REQUEST, 'User already exists', { conflictField: 'email' });
    }
    const user = await service.registerUser({ email, password });
    const userObj = user.toObject();
    delete userObj.password;

    // Generate tokens
    const accessToken = generateAccessToken(user);
    const refreshTokenValue = generateRefreshToken(user);
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);

    // Store refresh token in DB
    try {
      const savedToken = await RefreshToken.create({ user: user._id, token: refreshTokenValue, expiresAt });
      console.log('Refresh token saved in collection "refreshtokens":', savedToken);
    } catch (tokenErr) {
      console.error('Failed to save refresh token:', tokenErr);
    }

    // Set refresh token as cookie
    res.cookie('refreshToken', refreshTokenValue, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'strict',
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });

    return sendResponse(res, HTTP.CREATED, 'User registered successfully', { user: userObj, accessToken });
  } catch (err) {
    res.clearCookie('refreshToken');
    let errors = (err.errors && typeof err.errors === 'object' && Object.keys(err.errors).length > 0) ? err.errors : {};
    return sendError(res, err.status || HTTP.SERVER_ERROR, err.message || 'Registration failed', errors);
  }
};


// Helper: Generate tokens
const generateAccessToken = (user) => jwt.sign(
  { id: user._id },
  process.env.JWT_ACCESS_SECRET,
  { expiresIn: process.env.JWT_ACCESS_EXPIRES || '30m' }
);

const generateRefreshToken = (user) => jwt.sign(
  { id: user._id },
  process.env.JWT_REFRESH_SECRET,
  { expiresIn: process.env.JWT_REFRESH_EXPIRES || '7d' }
);

// Signup (register new user)
export const signup = async (req, res) => {
  const schema = Joi.object({
    email: Joi.string().email().required(),
    password: Joi.string().min(8).max(32).pattern(/[A-Z]/).pattern(/[0-9]/).required(),
  });
  const { error } = schema.validate(req.body);
  if (error) return sendError(res, HTTP.BAD_REQUEST, 'Invalid input', { details: error.details });

  const { email, password } = req.body;
  try {
    const existingUser = await User.findOne({ email });
    if (existingUser) return sendError(res, HTTP.BAD_REQUEST, 'User already exists');
    const user = new User({ email, password });
    await user.save();
    const userObj = user.toObject();
    delete userObj.password;
    return sendResponse(res, HTTP.CREATED, 'User registered successfully', { user: userObj });
  } catch (err) {
    return sendError(res, HTTP.SERVER_ERROR, 'Registration failed', {});
  }
};

// Login
export const login = async (req, res) => {
  const schema = Joi.object({
    email: Joi.string().email().required(),
    password: Joi.string().required(),
  });
  const { error } = schema.validate(req.body);
  if (error) return sendError(res, HTTP.BAD_REQUEST, 'Invalid credentials');

  const { email, password } = req.body;
  try {
    // Use service for authentication
    const token = await service.loginUser({ email, password });
    // Find user for refresh token
    const user = await User.findOne({ email });
    const accessToken = token;
    const refreshTokenValue = generateRefreshToken(user);
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);
    await RefreshToken.create({ user: user._id, token: refreshTokenValue, expiresAt });
    res.cookie('refreshToken', refreshTokenValue, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'strict',
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });
    return sendResponse(res, HTTP.OK, 'Login successful', { accessToken });
  } catch (err) {
    console.error('Login error:', err);
    return sendError(res, err.status || HTTP.SERVER_ERROR, err.message || 'Login failed');
  }
};

// Refresh Token
export const refreshToken = async (req, res) => {
  const token = req.cookies.refreshToken || req.body.refreshToken;
  if (!token) return sendError(res, HTTP.UNAUTHORIZED, 'No refresh token provided');
  try {
    const payload = jwt.verify(token, process.env.JWT_REFRESH_SECRET);
    const stored = await RefreshToken.findOne({ token, revoked: false });
    if (!stored || stored.expiresAt < new Date()) {
      return sendError(res, HTTP.UNAUTHORIZED, 'Refresh token expired or revoked');
    }
    const user = await User.findById(payload.id);
    if (!user) return sendError(res, HTTP.UNAUTHORIZED, 'User not found');
    const accessToken = generateAccessToken(user);
    return sendResponse(res, HTTP.OK, 'Token refreshed', { accessToken });
  } catch (err) {
    return sendError(res, HTTP.UNAUTHORIZED, 'Invalid refresh token');
  }
};

// Logout
export const logout = async (req, res) => {
  const token = req.cookies.refreshToken || req.body.refreshToken;
  if (!token) return sendError(res, HTTP.BAD_REQUEST, 'No refresh token provided');
  try {
    await RefreshToken.findOneAndUpdate({ token }, { revoked: true });
    res.clearCookie('refreshToken');
    return sendResponse(res, HTTP.OK, 'Logged out successfully');
  } catch (err) {
    return sendError(res, HTTP.SERVER_ERROR, 'Logout failed');
  }
};

// Password Reset Request
export const requestPasswordReset = async (req, res) => {
  const { email } = req.body;
  const user = await User.findOne({ email });
  if (!user) return sendError(res, HTTP.NOT_FOUND, 'User not found');
  const resetToken = crypto.randomBytes(32).toString('hex');
  user.resetToken = resetToken;
  user.resetTokenExpires = Date.now() + 3600000; // 1 hour
  await user.save();
  // TODO: Send resetToken via email
  return sendResponse(res, HTTP.OK, 'Password reset token sent');
};

// Password Reset
export const resetPassword = async (req, res) => {
  const { token, newPassword } = req.body;
  const user = await User.findOne({
    resetToken: token,
    resetTokenExpires: { $gt: Date.now() }
  });
  if (!user) return sendError(res, HTTP.BAD_REQUEST, 'Invalid or expired token');
  user.password = newPassword;
  user.resetToken = undefined;
  user.resetTokenExpires = undefined;
  await user.save();
  return sendResponse(res, HTTP.OK, 'Password reset successful');
};
