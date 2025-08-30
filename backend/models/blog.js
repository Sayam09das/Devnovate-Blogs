// backend/models/blog.js
const mongoose = require("mongoose");

const blogSchema = new mongoose.Schema({
    title: {
        type: String,
        required: true,
        trim: true
    },
    content: {
        type: String,
        required: true
    },
    author: {
        type: mongoose.Schema.Types.ObjectId,
        ref: "Admin", // updated to Admin
        required: true
    },
    status: {
        type: String,
        enum: ["pending", "approved", "rejected", "hidden"],
        default: "pending"
    },
    likes: [
        {
            type: mongoose.Schema.Types.ObjectId,
            ref: "Admin" // likes also from admins
        }
    ],
    comments: [
        {
            type: mongoose.Schema.Types.ObjectId,
            ref: "Comment"
        }
    ],
    createdAt: {
        type: Date,
        default: Date.now
    }
});

module.exports = mongoose.model("Blog", blogSchema);
