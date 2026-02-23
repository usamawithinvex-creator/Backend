import { STATUS, HTTP, MESSAGES } from '../constants/index.js';

const errorHandler = (err, req, res, next) => {
  console.error(err);
  res.status(err.status || HTTP.SERVER_ERROR).json({
    status: STATUS.ERROR,
    message: err.message || MESSAGES.SERVER_ERROR,
    errors: (err.errors && typeof err.errors === 'object' && Object.keys(err.errors).length > 0) ? err.errors : {},
  });
};

export default errorHandler;
