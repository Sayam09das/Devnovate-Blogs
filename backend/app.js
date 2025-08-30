const express = require('express');
const app = express();
const path = require('path');
const cors = require('cors');
const bodyParser = require('body-parser');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
require('dotenv').config();


app.use(cors({
    origin: 'http://localhost:5173',
    credentials: true
}));
app.use(express.json());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(helmet());


const authRoutes = require('./routes/authRoutes');
const adminRoutes = require('./routes/adminRoutes');
const blogRoutes = require('./routes/blogRoute');
const adminBlogRoutes = require('./routes/adminBlogRoute');

app.use('/auth', authRoutes);
app.use('/admin', adminRoutes);
app.use('/blogs', blogRoutes);
app.use('/admin/blogs', adminBlogRoutes);




module.exports = app;