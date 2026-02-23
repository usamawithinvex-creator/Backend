import { STATUS, HTTP } from '../constants/index.js';



export const sendResponse = (res, statusCode, message, data = null) => {
  res.status(statusCode).json({
    status: STATUS.SUCCESS,
    message,
    data,
  });
};

export const sendError = (res, statusCode, message, errors = null) => {
  res.status(statusCode).json({
    status: STATUS.ERROR,
    message,
    errors: errors || {},
  });
};