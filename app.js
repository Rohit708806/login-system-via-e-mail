require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const bodyParser = require("body-parser");
const cookieParser = require("cookie-parser");
const nodemailer = require("nodemailer");
const jwt = require("jsonwebtoken");
const User = require("./models/User");

const app = express();

// Middleware
app.use(bodyParser.urlencoded({ extended: true }));
app.use(cookieParser());
app.set("view engine", "ejs");

// DB connect
mongoose
  .connect(process.env.MONGO_URI)
  .then(() => console.log("MongoDB Connected"))
  .catch((err) => console.log(err));

let otpStore = {}; // temporary OTP storage

// Gmail Transporter
const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.GMAIL_USER,
    pass: process.env.GMAIL_PASS,
  },
});

// ----------------------- REGISTER -----------------------
app.get("/register", (req, res) => {
  res.render("register");
});

app.post("/register/send-otp", async (req, res) => {
  const { name, email } = req.body;

  // Check if already registered
  const exists = await User.findOne({ email });
  if (exists) return res.send("User already registered. Please login.");

  const otp = Math.floor(100000 + Math.random() * 900000).toString();

  otpStore[email] = { otp, name, type: "register" };

  await transporter.sendMail({
    from: process.env.GMAIL_USER,
    to: email,
    subject: "Registration OTP",
    text: `Your OTP is ${otp}`,
  });

  res.render("verify", { email });
});

// ----------------------- LOGIN -----------------------
app.get("/login", (req, res) => {
  res.render("login");
});

app.post("/login/send-otp", async (req, res) => {
  const { email } = req.body;

  const user = await User.findOne({ email });
  if (!user) return res.send("User not registered.");

  const otp = Math.floor(100000 + Math.random() * 900000).toString();

  otpStore[email] = { otp, type: "login" };

  await transporter.sendMail({
    from: process.env.GMAIL_USER,
    to: email,
    subject: "Login OTP",
    text: `Your OTP is ${otp}`,
  });

  res.render("verify", { email });
});

// ----------------------- UNIVERSAL OTP VERIFY -----------------------
app.post("/verify-otp", async (req, res) => {
  const { email, otp } = req.body;

  if (!otpStore[email] || otpStore[email].otp !== otp) {
    return res.send("Invalid OTP. <a href='/login'>Try Again</a>");
  }

  // Register Case
  if (otpStore[email].type === "register") {
    await User.create({ name: otpStore[email].name, email });
    delete otpStore[email];
    return res.send("Registration Successful! <a href='/login'>Login Now</a>");
  }

  // Login Case
  if (otpStore[email].type === "login") {
    const token = jwt.sign({ email }, process.env.JWT_SECRET, {
      expiresIn: "1h",
    });

    res.cookie("token", token, { httpOnly: true });
    delete otpStore[email];
    return res.redirect("/dashboard");
  }

  res.send("Something went wrong.");
});

// ------------------- AUTH MIDDLEWARE -------------------
function auth(req, res, next) {
  const token = req.cookies.token;
  if (!token) return res.redirect("/login");

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.redirect("/login");
  }
}

// ----------------------- DASHBOARD -----------------------
app.get("/dashboard", auth, async (req, res) => {
  const user = await User.findOne({ email: req.user.email });
  res.render("dashboard", { user });
});

// ----------------------- LOGOUT -----------------------
app.get("/logout", (req, res) => {
  res.clearCookie("token");
  res.redirect("/login");
});

// ----------------------- SERVER -----------------------
app.listen(3000, () =>
  console.log("Server running on http://localhost:3000")
);
