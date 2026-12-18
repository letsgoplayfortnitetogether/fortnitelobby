
import express from "express";
import http from "http";
import path from "path";
import { fileURLToPath } from "url";
import { Server } from "socket.io";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import * as cheerio from "cheerio";
import { Pool } from "pg";
import crypto from "crypto";

const app = express();
const server = http.createServer(app);

const io = new Server(server, {
  cors: {
    origin: true,
    credentials: true
  }
});

const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL;
const ADMIN_PASSWORD = process.env.SAVNAC_ADMIN_PASSWORD;

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.join(__dirname, "public");

app.set("trust proxy", 1);

app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false
}));

app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));
app.use(express.static(PUBLIC_DIR));

app.get("/", (req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, "index.html"));
});

const pool = DATABASE_URL
  ? new Pool({
      connectionString: DATABASE_URL,
      ssl: process.env.NODE_ENV === "production"
        ? { rejectUnauthorized: false }
        : undefined
    })
  : null;

// -------------------- DATABASE --------------------

function databaseRequired(req, res, next) {
  if (!pool) {
    return res.status(503).json({
      error: "Database is not configured."
    });
  }

  next();
}

async function initializeDatabase() {
  if (!pool) {
    console.error("DATABASE_URL is missing.");
    return;
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS savnac_users (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS savnac_sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES savnac_users(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS savnac_messages (
      id BIGSERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES savnac_users(id) ON DELETE SET NULL,
      email TEXT,
      display_name TEXT NOT NULL,
      body TEXT NOT NULL,
      room TEXT NOT NULL DEFAULT 'public',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS savnac_messages_room_created_idx
    ON savnac_messages(room, created_at)
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS savnac_sessions_expiry_idx
    ON savnac_sessions(expires_at)
  `);

  // Admin sessions
  await pool.query(`
    CREATE TABLE IF NOT EXISTS savnac_admin_sessions (
      token_hash TEXT PRIMARY KEY,
      expires_at TIMESTAMPTZ NOT NULL
    )
  `);

  // Login activity
  await pool.query(`
    CREATE TABLE IF NOT EXISTS savnac_login_activity (
      id BIGSERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES savnac_users(id) ON DELETE SET NULL,
      email TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS savnac_login_activity_created_idx
    ON savnac_login_activity(created_at DESC)
  `);

  // Announcements
  await pool.query(`
    CREATE TABLE IF NOT EXISTS savnac_announcements (
      id BIGSERIAL PRIMARY KEY,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  // Games
  await pool.query(`
    CREATE TABLE IF NOT EXISTS savnac_games (
      id BIGSERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      url TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'Other',
      image TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  console.log("Savnac database tables are ready.");
}

// -------------------- AUTH HELPERS --------------------

function hashToken(token) {
  return crypto.createHash("sha256")
    .update(token)
    .digest("hex");
}

function makePasswordHash(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");

  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, savedHash] = String(stored || "").split(":");

  if (!salt || !savedHash) return false;

  const hash = crypto.scryptSync(password, salt, 64);
  const saved = Buffer.from(savedHash, "hex");

  return saved.length === hash.length &&
    crypto.timingSafeEqual(hash, saved);
}

function getCookie(req, name) {
  const cookieHeader = req.headers.cookie || "";

  for (const part of cookieHeader.split(";")) {
    const trimmed = part.trim();
    const index = trimmed.indexOf("=");

    if (index === -1) continue;

    const key = trimmed.slice(0, index);
    const value = trimmed.slice(index + 1);

    if (key === name) {
      try {
        return decodeURIComponent(value);
      } catch {
        return null;
      }
    }
  }

  return null;
}

function setCookie(res, name, token, maxAge) {
  const secure = process.env.NODE_ENV === "production"
    ? "; Secure"
    : "";

  res.setHeader(
    "Set-Cookie",
    `${name}=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Strict; Max-Age=${maxAge}${secure}`
  );
}

function clearCookie(res, name) {
  const secure = process.env.NODE_ENV === "production"
    ? "; Secure"
    : "";

  res.setHeader(
    "Set-Cookie",
    `${name}=; HttpOnly; Path=/; SameSite=Strict; Max-Age=0${secure}`
  );
}

function setSessionCookie(res, token) {
  setCookie(res, "savnac_session", token, 2592000);
}

function clearSessionCookie(res) {
  clearCookie(res, "savnac_session");
}

async function getUserFromToken(token) {
  if (!pool || !token) return null;

  const result = await pool.query(
    `SELECT u.id, u.email
     FROM savnac_sessions s
     JOIN savnac_users u ON u.id = s.user_id
     WHERE s.token_hash = $1
       AND s.expires_at > NOW()
     LIMIT 1`,
    [hashToken(token)]
  );

  return result.rows[0] || null;
}

async function requireUser(req, res, next) {
  try {
    const token = getCookie(req, "savnac_session");
    const user = await getUserFromToken(token);

    if (!user) {
      return res.status(401).json({
        error: "Please sign in to use Savnac."
      });
    }

    req.user = user;
    next();

  } catch (error) {
    console.error("Authentication error:", error.message);

    res.status(500).json({
      error: "Could not verify your account."
    });
  }
}

// -------------------- ADMIN AUTHENTICATION --------------------

const adminLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: "draft-8",
  legacyHeaders: false
});

async function requireAdmin(req, res, next) {
  try {
    const token = getCookie(req, "savnac_admin_session");

    if (!token || !pool) {
      return res.status(401).json({
        error: "Admin authentication required."
      });
    }

    const result = await pool.query(
      `SELECT token_hash
       FROM savnac_admin_sessions
       WHERE token_hash = $1
         AND expires_at > NOW()
       LIMIT 1`,
      [hashToken(token)]
    );

    if (!result.rows.length) {
      clearCookie(res, "savnac_admin_session");

      return res.status(401).json({
        error: "Admin session expired. Please sign in again."
      });
    }

    next();

  } catch (error) {
    console.error("Admin authentication error:", error.message);

    res.status(500).json({
      error: "Could not verify admin session."
    });
  }
}

// Admin login
app.post(
  "/api/admin/login",
  databaseRequired,
  adminLimiter,
  async (req, res) => {
    try {
      if (!ADMIN_PASSWORD) {
        return res.status(503).json({
          error: "SAVNAC_ADMIN_PASSWORD is not configured in Render."
        });
      }

      const password = String(req.body.password || "");

      const supplied = Buffer.from(password);
      const expected = Buffer.from(ADMIN_PASSWORD);

      const valid =
        supplied.length === expected.length &&
        crypto.timingSafeEqual(supplied, expected);

      if (!valid) {
        return res.status(401).json({
          error: "Incorrect admin password."
        });
      }

      const token = crypto.randomBytes(48).toString("hex");

      await pool.query(
        `INSERT INTO savnac_admin_sessions(token_hash, expires_at)
         VALUES($1, NOW() + INTERVAL '8 hours')`,
        [hashToken(token)]
      );

      setCookie(
        res,
        "savnac_admin_session",
        token,
        28800
      );

      res.json({
        ok: true,
        message: "Admin login successful."
      });

    } catch (error) {
      console.error("Admin login failed:", error.message);

      res.status(500).json({
        error: "Could not sign in."
      });
    }
  }
);

// Check admin session
app.get(
  "/api/admin/me",
  databaseRequired,
  requireAdmin,
  (req, res) => {
    res.json({
      ok: true,
      admin: true
    });
  }
);

// Admin logout
app.post(
  "/api/admin/logout",
  databaseRequired,
  requireAdmin,
  async (req, res) => {
    try {
      const token = getCookie(req, "savnac_admin_session");

      if (token) {
        await pool.query(
          "DELETE FROM savnac_admin_sessions WHERE token_hash = $1",
          [hashToken(token)]
        );
      }

      clearCookie(res, "savnac_admin_session");

      res.json({ ok: true });

    } catch (error) {
      console.error("Admin logout failed:", error.message);

      res.status(500).json({
        error: "Could not sign out."
      });
    }
  }
);

// -------------------- RATE LIMITING --------------------

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: "draft-8",
  legacyHeaders: false
});

const chatLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 40,
  standardHeaders: "draft-8",
  legacyHeaders: false
});

// -------------------- ACCOUNT ROUTES --------------------

app.post(
  "/api/auth/register",
  databaseRequired,
  authLimiter,
  async (req, res) => {
    try {
      const email = String(req.body.email || "")
        .trim()
        .toLowerCase();

      const password = String(req.body.password || "");

      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return res.status(400).json({
          error: "Enter a valid email address."
        });
      }

      if (password.length < 8) {
        return res.status(400).json({
          error: "Your password must be at least 8 characters."
        });
      }

      const passwordHash = makePasswordHash(password);

      const result = await pool.query(
        `INSERT INTO savnac_users(email, password_hash)
         VALUES($1, $2)
         RETURNING id, email`,
        [email, passwordHash]
      );

      const user = result.rows[0];

      await pool.query(
        `INSERT INTO savnac_login_activity(user_id, email)
         VALUES($1, $2)`,
        [user.id, user.email]
      );

      const token = crypto.randomBytes(32).toString("hex");

      await pool.query(
        `INSERT INTO savnac_sessions(token_hash, user_id, expires_at)
         VALUES($1, $2, NOW() + INTERVAL '30 days')`,
        [hashToken(token), user.id]
      );

      setSessionCookie(res, token);

      res.json({
        ok: true,
        user
      });

    } catch (error) {
      if (error.code === "23505") {
        return res.status(409).json({
          error: "An account with that email already exists."
        });
      }

      console.error("Registration error:", error.message);

      res.status(500).json({
        error: "Could not create your account."
      });
    }
  }
);

app.post(
  "/api/auth/login",
  databaseRequired,
  authLimiter,
  async (req, res) => {
    try {
      const email = String(req.body.email || "")
        .trim()
        .toLowerCase();

      const password = String(req.body.password || "");

      const result = await pool.query(
        `SELECT id, email, password_hash
         FROM savnac_users
         WHERE email = $1
         LIMIT 1`,
        [email]
      );

      const user = result.rows[0];

      if (!user || !verifyPassword(password, user.password_hash)) {
        return res.status(401).json({
          error: "Incorrect email or password."
        });
      }

      await pool.query(
        `INSERT INTO savnac_login_activity(user_id, email)
         VALUES($1, $2)`,
        [user.id, user.email]
      );

      const token = crypto.randomBytes(32).toString("hex");

      await pool.query(
        `INSERT INTO savnac_sessions(token_hash, user_id, expires_at)
         VALUES($1, $2, NOW() + INTERVAL '30 days')`,
        [hashToken(token), user.id]
      );

      setSessionCookie(res, token);

      res.json({
        ok: true,
        user: {
          id: user.id,
          email: user.email
        }
      });

    } catch (error) {
      console.error("Login error:", error.message);

      res.status(500).json({
        error: "Could not sign in."
      });
    }
  }
);

app.get(
  "/api/auth/me",
  databaseRequired,
  requireUser,
  (req, res) => {
    res.json({
      ok: true,
      user: req.user
    });
  }
);

app.post(
  "/api/auth/logout",
  databaseRequired,
  async (req, res) => {
    try {
      const token = getCookie(req, "savnac_session");

      if (token) {
        await pool.query(
          "DELETE FROM savnac_sessions WHERE token_hash = $1",
          [hashToken(token)]
        );
      }

      clearSessionCookie(res);

      res.json({ ok: true });

    } catch (error) {
      console.error("Logout error:", error.message);

      res.status(500).json({
        error: "Could not sign out."
      });
    }
  }
);

// -------------------- CHAT HELPERS --------------------

function cleanRoom(value) {
  return value === "private" ? "private" : "public";
}

function formatMessage(message) {
  return {
    id: message.id,
    name:
      message.display_name ||
      message.email?.split("@")[0] ||
      "User",
    email: message.email,
    feedback: message.body,
    time: new Date(message.created_at).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit"
    }),
    createdAt: message.created_at,
    private: message.room === "private"
  };
}

// -------------------- LOAD CHAT --------------------

app.get(
  "/api/chat",
  databaseRequired,
  requireUser,
  async (req, res) => {
    try {
      const room = cleanRoom(req.query.room);

      const result = await pool.query(
        `SELECT id, user_id, email, display_name, body, room, created_at
         FROM savnac_messages
         WHERE room = $1
         ORDER BY created_at DESC
         LIMIT 150`,
        [room]
      );

      res.json({
        ok: true,
        messages: result.rows.reverse().map(formatMessage)
      });

    } catch (error) {
      console.error("Loading chat failed:", error.message);

      res.status(500).json({
        error: "Could not load messages."
      });
    }
  }
);

// -------------------- SEND CHAT MESSAGE --------------------

app.post(
  "/api/chat",
  databaseRequired,
  requireUser,
  chatLimiter,
  async (req, res) => {
    try {
      const body = String(
        req.body.body || req.body.message || ""
      ).trim();

      const displayName = String(
        req.body.displayName ||
        req.body.name ||
        req.user.email.split("@")[0]
      ).trim().slice(0, 30);

      const room = cleanRoom(req.body.room);

      if (!body || body.length > 200 || !displayName) {
        return res.status(400).json({
          error: "Check your message and display name."
        });
      }

      const result = await pool.query(
        `INSERT INTO savnac_messages
          (user_id, email, display_name, body, room)
         VALUES($1, $2, $3, $4, $5)
         RETURNING id, user_id, email, display_name, body, room, created_at`,
        [
          req.user.id,
          req.user.email,
          displayName,
          body,
          room
        ]
      );

      const message = formatMessage(result.rows[0]);

      io.to(room).emit("chatMessage", message);

      res.json({
        ok: true,
        message
      });

    } catch (error) {
      console.error("Sending chat message failed:", error.message);

      res.status(500).json({
        error: "Could not send your message."
      });
    }
  }
);

// -------------------- CLEAR CHAT --------------------

async function clearChatRoom(room) {
  await pool.query(
    "DELETE FROM savnac_messages WHERE room = $1",
    [room]
  );

  io.to(room).emit("chatCleared", { room });
}

app.post(
  "/api/chat/clear",
  databaseRequired,
  requireUser,
  async (req, res) => {
    try {
      const room = cleanRoom(req.body.room);

      await clearChatRoom(room);

      res.json({ ok: true, room });

    } catch (error) {
      console.error("Clearing chat failed:", error.message);

      res.status(500).json({
        error: "Could not clear messages."
      });
    }
  }
);

app.delete(
  "/api/chat",
  databaseRequired,
  requireUser,
  async (req, res) => {
    try {
      const room = cleanRoom(req.body.room);

      await clearChatRoom(room);

      res.json({ ok: true, room });

    } catch (error) {
      console.error("Deleting chat messages failed:", error.message);

      res.status(500).json({
        error: "Could not delete messages."
      });
    }
  }
);

// -------------------- ADMIN DASHBOARD API --------------------

// Overview statistics
app.get(
  "/api/admin/stats",
  databaseRequired,
  requireAdmin,
  async (req, res) => {
    try {
      const [users, logins, messages, announcements, games] =
        await Promise.all([
          pool.query("SELECT COUNT(*) FROM savnac_users"),
          pool.query("SELECT COUNT(*) FROM savnac_login_activity"),
          pool.query("SELECT COUNT(*) FROM savnac_messages"),
          pool.query("SELECT COUNT(*) FROM savnac_announcements"),
          pool.query("SELECT COUNT(*) FROM savnac_games")
        ]);

      const unique = await pool.query(
        "SELECT COUNT(DISTINCT email) FROM savnac_login_activity"
      );

      res.json({
        ok: true,
        users: Number(users.rows[0].count),
        logins: Number(logins.rows[0].count),
        messages: Number(messages.rows[0].count),
        announcements: Number(announcements.rows[0].count),
        games: Number(games.rows[0].count),
        uniqueAccounts: Number(unique.rows[0].count)
      });

    } catch (error) {
      console.error("Admin stats failed:", error.message);

      res.status(500).json({
        error: "Could not load statistics."
      });
    }
  }
);

// Registered accounts
app.get(
  "/api/admin/users",
  databaseRequired,
  requireAdmin,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT id, email, created_at
         FROM savnac_users
         ORDER BY created_at DESC
         LIMIT 500`
      );

      res.json({
        ok: true,
        users: result.rows
      });

    } catch (error) {
      console.error("Admin users failed:", error.message);

      res.status(500).json({
        error: "Could not load accounts."
      });
    }
  }
);

// Login history
app.get(
  "/api/admin/activity",
  databaseRequired,
  requireAdmin,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT id, user_id, email, created_at
         FROM savnac_login_activity
         ORDER BY created_at DESC
         LIMIT 200`
      );

      res.json({
        ok: true,
        activity: result.rows
      });

    } catch (error) {
      console.error("Admin activity failed:", error.message);

      res.status(500).json({
        error: "Could not load activity."
      });
    }
  }
);

// View chat messages
app.get(
  "/api/admin/chat",
  databaseRequired,
  requireAdmin,
  async (req, res) => {
    try {
      const room = cleanRoom(req.query.room);

      const result = await pool.query(
        `SELECT id, user_id, email, display_name, body, room, created_at
         FROM savnac_messages
         WHERE room = $1
         ORDER BY created_at DESC
         LIMIT 200`,
        [room]
      );

      res.json({
        ok: true,
        messages: result.rows
      });

    } catch (error) {
      console.error("Admin chat failed:", error.message);

      res.status(500).json({
        error: "Could not load chat messages."
      });
    }
  }
);

// Delete one message
app.delete(
  "/api/admin/chat/:id",
  databaseRequired,
  requireAdmin,
  async (req, res) => {
    try {
      const id = req.params.id;

      if (!/^\d+$/.test(id)) {
        return res.status(400).json({
          error: "Invalid message ID."
        });
      }

      const result = await pool.query(
        `DELETE FROM savnac_messages
         WHERE id = $1
         RETURNING id, room`,
        [id]
      );

      if (!result.rowCount) {
        return res.status(404).json({
          error: "Message not found."
        });
      }

      const message = result.rows[0];

      io.to(message.room).emit("chatMessageDeleted", {
        id: message.id
      });

      res.json({ ok: true });

    } catch (error) {
      console.error("Admin message deletion failed:", error.message);

      res.status(500).json({
        error: "Could not delete message."
      });
    }
  }
);

// Admin-only clear all messages in a room
app.delete(
  "/api/admin/chat",
  databaseRequired,
  requireAdmin,
  async (req, res) => {
    try {
      const room = cleanRoom(req.body.room);

      await clearChatRoom(room);

      res.json({
        ok: true,
        room
      });

    } catch (error) {
      console.error("Admin chat clearing failed:", error.message);

      res.status(500).json({
        error: "Could not clear chat."
      });
    }
  }
);

// -------------------- ADMIN ANNOUNCEMENTS --------------------

app.get(
  "/api/admin/announcements",
  databaseRequired,
  requireAdmin,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT id, title, message, created_at
         FROM savnac_announcements
         ORDER BY created_at DESC
         LIMIT 100`
      );

      res.json({
        ok: true,
        announcements: result.rows
      });

    } catch (error) {
      console.error("Loading announcements failed:", error.message);

      res.status(500).json({
        error: "Could not load announcements."
      });
    }
  }
);

app.post(
  "/api/admin/announcements",
  databaseRequired,
  requireAdmin,
  async (req, res) => {
    try {
      const title = String(req.body.title || "").trim();
      const message = String(req.body.message || "").trim();

      if (!title || !message || title.length > 120 || message.length > 2000) {
        return res.status(400).json({
          error: "Enter a title and message within the allowed lengths."
        });
      }

      const result = await pool.query(
        `INSERT INTO savnac_announcements(title, message)
         VALUES($1, $2)
         RETURNING id, title, message, created_at`,
        [title, message]
      );

      io.emit("announcementUpdated");

      res.json({
        ok: true,
        announcement: result.rows[0]
      });

    } catch (error) {
      console.error("Creating announcement failed:", error.message);

      res.status(500).json({
        error: "Could not create announcement."
      });
    }
  }
);

app.delete(
  "/api/admin/announcements/:id",
  databaseRequired,
  requireAdmin,
  async (req, res) => {
    try {
      if (!/^\d+$/.test(req.params.id)) {
        return res.status(400).json({
          error: "Invalid announcement ID."
        });
      }

      const result = await pool.query(
        "DELETE FROM savnac_announcements WHERE id = $1",
        [req.params.id]
      );

      if (!result.rowCount) {
        return res.status(404).json({
          error: "Announcement not found."
        });
      }

      io.emit("announcementUpdated");

      res.json({ ok: true });

    } catch (error) {
      console.error("Deleting announcement failed:", error.message);

      res.status(500).json({
        error: "Could not delete announcement."
      });
    }
  }
);

// Public announcements for the website
app.get(
  "/api/announcements",
  databaseRequired,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT id, title, message, created_at
         FROM savnac_announcements
         ORDER BY created_at DESC
         LIMIT 20`
      );

      res.json({
        ok: true,
        announcements: result.rows
      });

    } catch (error) {
      res.status(500).json({
        error: "Could not load announcements."
      });
    }
  }
);

// -------------------- ADMIN GAMES --------------------

app.get(
  "/api/admin/games",
  databaseRequired,
  requireAdmin,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT id, name, url, category, image, created_at
         FROM savnac_games
         ORDER BY created_at DESC`
      );

      res.json({
        ok: true,
        games: result.rows
      });

    } catch (error) {
      console.error("Loading games failed:", error.message);

      res.status(500).json({
        error: "Could not load games."
      });
    }
  }
);

app.post(
  "/api/admin/games",
  databaseRequired,
  requireAdmin,
  async (req, res) => {
    try {
      const name = String(req.body.name || "").trim();
      const url = String(req.body.url || "").trim();
      const category = String(req.body.category || "Other").trim();
      const image = String(req.body.image || "").trim();

      if (!name || name.length > 100) {
        return res.status(400).json({
          error: "Enter a valid game name."
        });
      }

      let parsed;

      try {
        parsed = new URL(url);
        if (!["http:", "https:"].includes(parsed.protocol)) throw new Error();
      } catch {
        return res.status(400).json({
          error: "Enter a valid game URL."
        });
      }

      if (image) {
        try {
          const imageUrl = new URL(image);
          if (!["http:", "https:"].includes(imageUrl.protocol)) throw new Error();
        } catch {
          return res.status(400).json({
            error: "Enter a valid image URL."
          });
        }
      }

      const result = await pool.query(
        `INSERT INTO savnac_games(name, url, category, image)
         VALUES($1, $2, $3, $4)
         RETURNING id, name, url, category, image, created_at`,
        [name, parsed.href, category.slice(0, 50), image || null]
      );

      io.emit("gamesUpdated");

      res.json({
        ok: true,
        game: result.rows[0]
      });

    } catch (error) {
      console.error("Adding game failed:", error.message);

      res.status(500).json({
        error: "Could not add game."
      });
    }
  }
);

app.delete(
  "/api/admin/games/:id",
  databaseRequired,
  requireAdmin,
  async (req, res) => {
    try {
      if (!/^\d+$/.test(req.params.id)) {
        return res.status(400).json({
          error: "Invalid game ID."
        });
      }

      const result = await pool.query(
        "DELETE FROM savnac_games WHERE id = $1",
        [req.params.id]
      );

      if (!result.rowCount) {
        return res.status(404).json({
          error: "Game not found."
        });
      }

      io.emit("gamesUpdated");

      res.json({ ok: true });

    } catch (error) {
      console.error("Deleting game failed:", error.message);

      res.status(500).json({
        error: "Could not delete game."
      });
    }
  }
);

// Public games list
app.get(
  "/api/games",
  databaseRequired,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT id, name, url, category, image
         FROM savnac_games
         ORDER BY created_at DESC`
      );

      res.json({
        ok: true,
        games: result.rows
      });

    } catch (error) {
      res.status(500).json({
        error: "Could not load games."
      });
    }
  }
);

// -------------------- SEARCH PROXY --------------------

app.get("/api/search", async (req, res) => {
  try {
    const query = String(req.query.q || "").trim();

    if (!query) {
      return res.status(400).json({
        error: "Enter something to search."
      });
    }

    if (query.length > 300) {
      return res.status(400).json({
        error: "Search query is too long."
      });
    }

    const response = await fetch(
      `https://html.duckduckgo.com/html/?q=${encodeURIComponent(query)}`,
      {
        headers: {
          "User-Agent": "Mozilla/5.0 SavnacBrowser/1.0"
        },
        signal: AbortSignal.timeout(12000)
      }
    );

    if (!response.ok) {
      throw new Error(`Search provider returned ${response.status}`);
    }

    const html = await response.text();
    const $ = cheerio.load(html);
    const results = [];

    $(".result").each((index, element) => {
      if (results.length >= 10) return;

      const titleElement = $(element).find(".result__title a");
      const snippetElement = $(element).find(".result__snippet");

      const title = titleElement.text().trim();
      let url = titleElement.attr("href") || "";
      const snippet = snippetElement.text().trim();

      if (url.startsWith("//")) {
        url = `https:${url}`;
      }

      if (title && url) {
        results.push({
          title,
          url,
          snippet
        });
      }
    });

    res.json({
      ok: true,
      results
    });

  } catch (error) {
    console.error("Search failed:", error.message);

    res.status(502).json({
      error: "Search is temporarily unavailable."
    });
  }
});

// -------------------- HEALTH CHECK --------------------

app.get("/api/health", async (req, res) => {
  let databaseConnected = false;

  if (pool) {
    try {
      await pool.query("SELECT 1");
      databaseConnected = true;
    } catch (error) {
      console.error("Health database check failed:", error.message);
    }
  }

  res.status(databaseConnected || !pool ? 200 : 503).json({
    ok: databaseConnected || !pool,
    service: "Savnac Browser",
    databaseConfigured: Boolean(pool),
    databaseConnected
  });
});

// -------------------- START SERVER --------------------

async function startServer() {
  try {
    await initializeDatabase();

    server.listen(PORT, "0.0.0.0", () => {
      console.log(`Savnac server running on port ${PORT}`);
    });

  } catch (error) {
    console.error("Database initialization failed:", error);
    process.exit(1);
  }
}

startServer();
