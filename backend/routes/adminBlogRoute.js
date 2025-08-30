const express = require("express");
const Blog = require("../models/blog");
const { authenticateToken } = require("../middlewares/authMiddleware");

const router = express.Router();

// Admin only middleware
const adminOnly = (req, res, next) => {
    if (req.role !== "admin") return res.status(403).json({ message: "Admins only" });
    next();
};

// GET all pending blogs
router.get("/", authenticateToken(), adminOnly, async (req, res) => {
    try {
        const blogs = await Blog.find({ status: "pending" }).populate("author", "name email").sort({ createdAt: -1 });
        res.json(blogs);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Approve blog
router.put("/:id/approve", authenticateToken(), adminOnly, async (req, res) => {
    try {
        const blog = await Blog.findByIdAndUpdate(req.params.id, { status: "approved" }, { new: true });
        if (!blog) return res.status(404).json({ message: "Blog not found" });
        res.json({ message: "Blog approved", blog });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Reject blog
router.put("/:id/reject", authenticateToken(), adminOnly, async (req, res) => {
    try {
        const blog = await Blog.findByIdAndUpdate(req.params.id, { status: "rejected" }, { new: true });
        if (!blog) return res.status(404).json({ message: "Blog not found" });
        res.json({ message: "Blog rejected", blog });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Hide blog
router.put("/:id/hide", authenticateToken(), adminOnly, async (req, res) => {
    try {
        const blog = await Blog.findByIdAndUpdate(req.params.id, { status: "hidden" }, { new: true });
        if (!blog) return res.status(404).json({ message: "Blog not found" });
        res.json({ message: "Blog hidden", blog });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Delete blog
router.delete("/:id", authenticateToken(), adminOnly, async (req, res) => {
    try {
        const blog = await Blog.findByIdAndDelete(req.params.id);
        if (!blog) return res.status(404).json({ message: "Blog not found" });
        res.json({ message: "Blog deleted permanently" });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});



module.exports = router;
