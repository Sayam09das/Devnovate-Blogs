const nodemailer = require("nodemailer");

const sendEmail = async (to, subject, text, html) => {
    if (!process.env.MAIL_USER || !process.env.MAIL_PASS) {
        throw new Error("Email credentials are missing. Check MAIL_USER and MAIL_PASS in .env");
    }

    const transporter = nodemailer.createTransport({
        service: "gmail",
        auth: {
            user: process.env.MAIL_USER,
            pass: process.env.MAIL_PASS
        }
    });

    const mailOptions = {
        from: `"AlphaCodeX" <${process.env.MAIL_USER}>`,
        to,
        subject,
        text
    };

    if (html) {
        mailOptions.html = html;
    }

    await transporter.sendMail(mailOptions);
};

module.exports = sendEmail;
