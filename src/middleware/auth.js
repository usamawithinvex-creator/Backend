const { verifyToken } = require('../utils/jwt');
const { STATUS, HTTP, MESSAGES } = require('../constants');

const authMiddleware = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) {
    return res.status(HTTP.UNAUTHORIZED).json({
      status: STATUS.ERROR,
      message: MESSAGES.UNAUTHORIZED,
    });
  }
  const decoded = verifyToken(token);
  if (!decoded) {
    return res.status(HTTP.UNAUTHORIZED).json({
      status: STATUS.ERROR,
      message: MESSAGES.UNAUTHORIZED,
    });
  }
  req.user = decoded;
  next();
};

module.exports = authMiddleware;
