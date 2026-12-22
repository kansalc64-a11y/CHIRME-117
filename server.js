const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
require("dotenv").config();

const app = express();
const db = new Database("chirme117.db");

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(session({
  secret: process.env.SESSION_SECRET || "change-this-secret",
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax" }
}));

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL
  )
`);

app.get("/", (req, res) => {
  res.send("Welcome to CHIRME 117!");
});

app.post("/register", async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password || password.length < 8) {
    return res.status(400).json({
      message: "Enter username and password of at least 8 characters"
    });
  }

  try {
    const hash = await bcrypt.hash(password, 12);
    db.prepare(
      "INSERT INTO users (username, password) VALUES (?, ?)"
    ).run(username, hash);

    res.json({ message: "Registration successful" });
  } catch {
    res.status(409).json({ message: "Username already exists" });
  }
});

app.post("/login", async (req, res) => {
  const { username, password } = req.body;

  const user = db.prepare(
    "SELECT * FROM users WHERE username = ?"
  ).get(username);

  if (!user || !(await bcrypt.compare(password, user.password))) {
    return res.status(401).json({ message: "Invalid login details" });
  }

  req.session.userId = user.id;
  res.json({ message: "Login successful" });
});

app.listen(process.env.PORT || 3000, () => {
  console.log("CHIRME 117 server running");
});
