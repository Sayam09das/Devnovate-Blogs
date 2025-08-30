// backend/routes/blogRoute.js
const express = require("express");
const Blog = require("../models/blog");
const Comment = require("../models/comment");
const { authenticateToken } = require("../middlewares/authMiddleware");

const router = express.Router();

// POST /blogs → Create blog (status: pending)
router.post("/", authenticateToken(), async (req, res) => {
    try {
        const { title, content } = req.body;
        const blog = new Blog({
            title,
            content,
            author: req.userId,
            status: "pending"
        });
        await blog.save();
        res.status(201).json({ message: "Blog created successfully!", blog });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: err.message });
    }
});

router.get("/", async (req, res) => {
    try {
        const blogs = await Blog.find({ status: "approved" })
            .populate("author", "name email") // now populates admin details
            .sort({ createdAt: -1 });
        res.json(blogs);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: err.message });
    }
});

// GET /blogs/:id → Get blog details + comments
router.get("/:id", async (req, res) => {
    try {
        const blog = await Blog.findById(req.params.id)
            .populate("author", "name email")
            .populate({
                path: "comments",
                populate: { path: "user", select: "name email" }, // matches comment schema
                options: { sort: { createdAt: -1 } }
            });
        if (!blog) return res.status(404).json({ error: "Blog not found" });
        res.json(blog);
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: err.message });
    }
});

// POST /blogs/:id/like → Like/unlike a blog
router.post("/:id/like", authenticateToken(), async (req, res) => {
    try {
        const blog = await Blog.findById(req.params.id);
        if (!blog) return res.status(404).json({ error: "Blog not found" });

        const index = blog.likes.indexOf(req.userId);
        if (index === -1) blog.likes.push(req.userId);
        else blog.likes.splice(index, 1);

        await blog.save();
        res.json({ message: "Blog like status updated", likes: blog.likes.length });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: err.message });
    }
});

// POST /blogs/:id/comment → Add comment
router.post("/:id/comment", authenticateToken(), async (req, res) => {
    try {
        const blog = await Blog.findById(req.params.id);
        if (!blog) return res.status(404).json({ error: "Blog not found" });

        const comment = new Comment({
            content: req.body.content, // use 'content' to match schema
            user: req.userId,
            blog: blog._id
        });

        await comment.save();
        blog.comments.push(comment._id);
        await blog.save();

        res.status(201).json({ message: "Comment added successfully", comment });
    } catch (err) {
        console.error(err);
        res.status(500).json({ error: err.message });
    }
});

module.exports = router;
