import bcrypt from 'bcryptjs';
import { User } from './model.js';
import { generateToken } from '../../utils/jwt.js';
import { STATUS, HTTP, MESSAGES } from '../../constants/index.js';

async function registerUser({ email, password }) {
	if (!email || !password) {
		throw { status: HTTP.BAD_REQUEST, message: MESSAGES.INVALID_CREDENTIALS };
	}
	const existingUser = await User.findOne({ email });
	if (existingUser) {
		throw { status: HTTP.BAD_REQUEST, message: MESSAGES.USER_EXISTS, errors: { conflictField: 'email' } };
	}
	const hashedPassword = await bcrypt.hash(password, 10);
	const user = await User.create({ email, password: hashedPassword });
	return user;
}

async function loginUser({ email, password }) {
	if (!email || !password) {
		throw { status: HTTP.BAD_REQUEST, message: MESSAGES.VALIDATION_ERROR };
	}
	const user = await User.findOne({ email });
	if (!user) {
		throw { status: HTTP.UNAUTHORIZED, message: MESSAGES.INVALID_CREDENTIALS };
	}
	const isMatch = await bcrypt.compare(password, user.password);
	if (!isMatch) {
		throw { status: HTTP.UNAUTHORIZED, message: MESSAGES.INVALID_CREDENTIALS };
	}
	const token = generateToken({ id: user._id, email: user.email });
	return token;
}

export default { registerUser, loginUser };
