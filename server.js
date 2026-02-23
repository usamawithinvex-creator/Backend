import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import morgan from 'morgan';

import connectDB from './src/config/db.js';
const app = express();

// Middleware
app.use(express.json());
app.use(cors());
app.use(helmet());
app.use(morgan('dev'));

// Main router with versioning
import mainRouter from './src/routes/index.js';
app.use('/api/v1', mainRouter);

// Error handler
import errorHandler from './src/middleware/errorHandler.js';
app.use(errorHandler);




const PORT = process.env.PORT || 5000;

connectDB().then(() => {
  app.listen(PORT, () => {
    console.log(`Server running on port  ${PORT}`);
  });
});
