const path = require("path");
const crypto = require("crypto");
const express = require("express");
const cookieParser = require("cookie-parser");
const mysql = require("mysql2/promise");
require("dotenv").config();

const app = express();
const port = process.env.PORT || 3000;
const dbName = process.env.DB_NAME || "bleezy_webnode";
const sessionCookieName = "bleezy_session";
const sessionDurationMs = 7 * 24 * 60 * 60 * 1000;
const cookieSecret = process.env.COOKIE_SECRET || "change-this-cookie-secret";

const pool = mysql.createPool({
  host: process.env.DB_HOST || "localhost",
  user: process.env.DB_USER || "root",
  password: process.env.DB_PASSWORD || "",
  database: dbName,
  waitForConnections: true,
  connectionLimit: 10
});

app.use(express.urlencoded({ extended: false }));
app.use(express.json());
app.use(cookieParser(cookieSecret));
app.use((req, res, next) => {
  if (["/home.html", "/dashboard", "/portfolio.html"].includes(req.path)) {
    res.set("Cache-Control", "no-store, no-cache, must-revalidate, private");
    res.set("Pragma", "no-cache");
    res.set("Expires", "0");
  }

  next();
});
app.use("/gif", express.static(path.join(__dirname, "gif")));
app.use("/scripts", express.static(path.join(__dirname, "scripts")));
app.use("/style", express.static(path.join(__dirname, "style")));

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "pages", "login.html"));
});

app.get("/login.html", (req, res) => {
  res.sendFile(path.join(__dirname, "pages", "login.html"));
});

app.get("/pages/login.html", (req, res) => {
  res.redirect("/login.html");
});

app.get("/dashboard", requireAuthPage, (req, res) => {
  res.sendFile(path.join(__dirname, "pages", "home.html"));
});

app.get("/db.html", (req, res) => {
  res.redirect("/home.html");
});

app.get("/home.html", requireAuthPage, (req, res) => {
  res.sendFile(path.join(__dirname, "pages", "home.html"));
});

app.get("/pages/home.html", requireAuthPage, (req, res) => {
  res.redirect("/home.html");
});

app.get("/portfolio.html", requireAuthPage, (req, res) => {
  res.sendFile(path.join(__dirname, "pages", "portfolio.html"));
});

app.get("/pages/portfolio.html", requireAuthPage, (req, res) => {
  res.redirect("/portfolio.html");
});

app.post("/login", async (req, res) => {
  const email = String(req.body.email || "").trim();
  const password = String(req.body.password || "");

  if (!email || !password) {
    return res.status(400).json({ message: "Email and password are required." });
  }

  try {
    const [rows] = await pool.execute(
      "SELECT Id, Name, Email, Password FROM users WHERE Email = ? LIMIT 1",
      [email]
    );

    if (rows.length === 0) {
      return res.status(401).json({ message: "Invalid email or password." });
    }

    const user = rows[0];
    const passwordMatches = verifyPassword(password, user.Password);

    if (!passwordMatches) {
      return res.status(401).json({ message: "Invalid email or password." });
    }

    await createSessionCookie(res, user);

    return res.json({
      message: "Login successful.",
      user: {
        id: user.Id,
        name: user.Name,
        email: user.Email
      }
    });
  } catch (error) {
    console.error("Login error:", error);
    return res.status(500).json({ message: "Database error. Please try again." });
  }
});

app.post("/signup", async (req, res) => {
  const name = String(req.body.name || "").trim();
  const email = String(req.body.email || "").trim();
  const password = String(req.body.password || "");

  if (!name || !email || !password) {
    return res.status(400).json({ message: "Name, email, and password are required." });
  }

  if (password.length < 6) {
    return res.status(400).json({ message: "Password must be at least 6 characters." });
  }

  try {
    const hashedPassword = hashPassword(password);
    const [result] = await pool.execute(
      "INSERT INTO users (Name, Email, Password) VALUES (?, ?, ?)",
      [name, email, hashedPassword]
    );
    const user = {
      Id: result.insertId,
      Name: name,
      Email: email
    };

    await createSessionCookie(res, user);

    return res.status(201).json({
      message: "Account created.",
      user: {
        id: user.Id,
        name,
        email
      }
    });
  } catch (error) {
    if (error && error.code === "ER_DUP_ENTRY") {
      return res.status(409).json({ message: "This email already has an account." });
    }

    console.error("Signup error:", error);
    return res.status(500).json({ message: "Database error. Please try again." });
  }
});

app.post("/logout", async (req, res) => {
  const token = req.signedCookies[sessionCookieName];

  if (token) {
    await deleteSession(token).catch((error) => {
      console.error("Logout cleanup error:", error);
    });
  }

  clearSessionCookie(res);
  res.json({ message: "Logged out." });
});

app.get("/api/me", requireAuthApi, (req, res) => {
  res.json({ user: req.user });
});

app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ server: "ok", database: "connected" });
  } catch (error) {
    res.json({
      server: "ok",
      database: "not connected",
      message: "Start MySQL and run database.sql, or check the .env database settings."
    });
  }
});

async function initializeDatabase() {
  if (!/^[A-Za-z0-9_]+$/.test(dbName)) {
    throw new Error("DB_NAME can only contain letters, numbers, and underscores.");
  }

  const connection = await mysql.createConnection({
    host: process.env.DB_HOST || "localhost",
    user: process.env.DB_USER || "root",
    password: process.env.DB_PASSWORD || "",
    multipleStatements: true
  });

  try {
    await connection.query(`CREATE DATABASE IF NOT EXISTS \`${dbName}\``);
    await connection.query(`USE \`${dbName}\``);
    await connection.query(`
      CREATE TABLE IF NOT EXISTS users (
        Id INT AUTO_INCREMENT PRIMARY KEY,
        Name VARCHAR(100) NOT NULL,
        Email VARCHAR(100) NOT NULL UNIQUE,
        Password VARCHAR(255) NOT NULL
      )
    `);
    await connection.query(`
      CREATE TABLE IF NOT EXISTS user_sessions (
        Id INT AUTO_INCREMENT PRIMARY KEY,
        UserId INT NOT NULL,
        SessionTokenHash CHAR(64) NOT NULL UNIQUE,
        ExpiresAt DATETIME NOT NULL,
        CreatedAt TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (UserId) REFERENCES users(Id) ON DELETE CASCADE
      )
    `);
  } finally {
    await connection.end();
  }
}

async function requireAuthPage(req, res, next) {
  const user = await getAuthenticatedUser(req).catch((error) => {
    console.error("Auth error:", error);
    return null;
  });

  if (!user) {
    clearSessionCookie(res);
    return res.redirect("/login.html");
  }

  req.user = user;
  return next();
}

async function requireAuthApi(req, res, next) {
  const user = await getAuthenticatedUser(req).catch((error) => {
    console.error("Auth error:", error);
    return null;
  });

  if (!user) {
    clearSessionCookie(res);
    return res.status(401).json({ message: "Please sign in again." });
  }

  req.user = user;
  return next();
}

async function getAuthenticatedUser(req) {
  const token = req.signedCookies[sessionCookieName];

  if (!token) {
    return null;
  }

  const tokenHash = hashSessionToken(token);
  const [rows] = await pool.execute(
    `
      SELECT users.Id, users.Name, users.Email
      FROM user_sessions
      INNER JOIN users ON users.Id = user_sessions.UserId
      WHERE user_sessions.SessionTokenHash = ?
        AND user_sessions.ExpiresAt > NOW()
      LIMIT 1
    `,
    [tokenHash]
  );

  if (rows.length === 0) {
    return null;
  }

  return {
    id: rows[0].Id,
    name: rows[0].Name,
    email: rows[0].Email
  };
}

async function createSessionCookie(res, user) {
  const token = crypto.randomBytes(32).toString("hex");
  const tokenHash = hashSessionToken(token);
  const expiresAt = new Date(Date.now() + sessionDurationMs);

  await pool.execute("DELETE FROM user_sessions WHERE ExpiresAt <= NOW()");
  await pool.execute(
    "INSERT INTO user_sessions (UserId, SessionTokenHash, ExpiresAt) VALUES (?, ?, ?)",
    [user.Id, tokenHash, toMysqlDateTime(expiresAt)]
  );

  res.cookie(sessionCookieName, token, {
    httpOnly: true,
    maxAge: sessionDurationMs,
    path: "/",
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    signed: true
  });
}

async function deleteSession(token) {
  await pool.execute("DELETE FROM user_sessions WHERE SessionTokenHash = ?", [hashSessionToken(token)]);
}

function clearSessionCookie(res) {
  res.clearCookie(sessionCookieName, {
    httpOnly: true,
    path: "/",
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    signed: true
  });
  res.clearCookie(sessionCookieName, {
    httpOnly: true,
    path: "/",
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production"
  });
}

function hashSessionToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function toMysqlDateTime(date) {
  return date.toISOString().slice(0, 19).replace("T", " ");
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `scrypt:${salt}:${hash}`;
}

function verifyPassword(password, storedPassword) {
  if (!storedPassword) {
    return false;
  }

  if (!storedPassword.startsWith("scrypt:")) {
    return password === storedPassword;
  }

  const [, salt, hash] = storedPassword.split(":");
  const storedHash = Buffer.from(hash, "hex");
  const suppliedHash = crypto.scryptSync(password, salt, 64);

  return storedHash.length === suppliedHash.length && crypto.timingSafeEqual(storedHash, suppliedHash);
}

initializeDatabase()
  .catch((error) => {
    console.warn("Database initialization skipped:", error.message || String(error));
  })
  .finally(() => {
    app.listen(port, () => {
      console.log(`Server running at http://localhost:${port}`);
    });
  });
