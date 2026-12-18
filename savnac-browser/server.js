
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

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.join(__dirname, "public");

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const PORT = process.env.PORT || 3000;

app.set("trust proxy", 1);

app.use(helmet({
  contentSecurityPolicy: false
}));

app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: true }));

app.use(express.static(PUBLIC_DIR));

const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.DATABASE_URL.includes("localhost")
        ? false
        : { rejectUnauthorized: false }
    })
  : null;

if (pool) {
  pool.on("error", (error) => {
    console.error("Database error:", error.message);
  });
}

let onlineUsers = 0;

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false
});

const searchLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 40,
  standardHeaders: true,
  legacyHeaders: false
});

const COOKIE_NAME = "savnac_session";
const SESSION_DAYS = 14;
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "").toLowerCase();

function databaseRequired(req, res, next) {
  if (!pool) {
    return res.status(503).json({
      error: "Database is not configured. Add DATABASE_URL in Render."
    });
  }

  next();
}

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

function verifyPassword(password, storedHash, salt) {
  const attempted = Buffer.from(hashPassword(password, salt), "hex");
  const stored = Buffer.from(storedHash, "hex");

  return attempted.length === stored.length &&
    crypto.timingSafeEqual(attempted, stored);
}

function getCookie(req, name) {
  const cookies = (req.headers.cookie || "").split(";");

  for (const cookie of cookies) {
    const [key, ...value] = cookie.trim().split("=");

    if (key === name) {
      return decodeURIComponent(value.join("="));
    }
  }

  return null;
}

function setSessionCookie(res, token) {
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: SESSION_DAYS * 24 * 60 * 60 * 1000,
    path: "/"
  });
}

function clearSessionCookie(res) {
  res.clearCookie(COOKIE_NAME, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/"
  });
}

async function getUserFromToken(token) {
  if (!pool || !token) return null;

  const result = await pool.query(
    `SELECT users.id, users.email
     FROM savnac_sessions sessions
     JOIN savnac_users users ON users.id = sessions.user_id
     WHERE sessions.token_hash = $1
     AND sessions.expires_at > NOW()`,
    [hashToken(token)]
  );

  return result.rows[0] || null;
}

async function requireUser(req, res, next) {
  try {
    const token = getCookie(req, COOKIE_NAME);
    const user = await getUserFromToken(token);

    if (!user) {
      return res.status(401).json({
        error: "Please sign in first."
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

async function initializeDatabase() {
  if (!pool) {
    console.warn("DATABASE_URL is missing. Account and chat APIs are disabled.");
    return;
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS savnac_users (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS savnac_sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER REFERENCES savnac_users(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS savnac_messages (
      id BIGSERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES savnac_users(id) ON DELETE SET NULL,
      email TEXT,
      body TEXT NOT NULL,
      room TEXT NOT NULL DEFAULT 'public',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      display_name TEXT
    )
  `);

  await pool.query(`
    CREATE INDEX IF NOT EXISTS savnac_messages_room_created_idx
    ON savnac_messages(room, created_at)
  `);

  console.log("Savnac database initialized.");
}

// Homepage
app.get("/", (req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, "index.html"));
});

// Health check
app.get("/api/health", (req, res) => {
  res.json({
    status: "ok",
    name: "Savnac Browser"
  });
});

// Register
app.post(
  "/api/auth/register",
  authLimiter,
  databaseRequired,
  async (req, res) => {
    try {
      const email = String(req.body.email || "").trim().toLowerCase();
      const password = String(req.body.password || "");

      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return res.status(400).json({
          error: "Enter a valid email address."
        });
      }

      if (password.length < 8 || password.length > 200) {
        return res.status(400).json({
          error: "Password must be at least 8 characters."
        });
      }

      const salt = crypto.randomBytes(16).toString("hex");
      const passwordHash = hashPassword(password, salt);

      const result = await pool.query(
        `INSERT INTO savnac_users (email, password_hash)
         VALUES ($1, $2)
         RETURNING id, email`,
        [email, `${salt}:${passwordHash}`]
      );

      const user = result.rows[0];
      const token = crypto.randomBytes(32).toString("hex");

      await pool.query(
        `INSERT INTO savnac_sessions (token_hash, user_id, expires_at)
         VALUES ($1, $2, NOW() + INTERVAL '14 days')`,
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

      console.error("Registration failed:", error.message);

      res.status(500).json({
        error: "Could not create your account."
      });
    }
  }
);

// Login
app.post(
  "/api/auth/login",
  authLimiter,
  databaseRequired,
  async (req, res) => {
    try {
      const email = String(req.body.email || "").trim().toLowerCase();
      const password = String(req.body.password || "");

      const result = await pool.query(
        "SELECT id, email, password_hash FROM savnac_users WHERE email=$1",
        [email]
      );

      const user = result.rows[0];

      if (!user) {
        return res.status(401).json({
          error: "Incorrect email or password."
        });
      }

      const [salt, storedHash] = user.password_hash.split(":");

      if (!salt || !storedHash ||
          !verifyPassword(password, storedHash, salt)) {
        return res.status(401).json({
          error: "Incorrect email or password."
        });
      }

      const token = crypto.randomBytes(32).toString("hex");

      await pool.query(
        `INSERT INTO savnac_sessions (token_hash, user_id, expires_at)
         VALUES ($1, $2, NOW() + INTERVAL '14 days')`,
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
      console.error("Login failed:", error.message);

      res.status(500).json({
        error: "Could not sign in."
      });
    }
  }
);

// Current account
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

// Logout
app.post(
  "/api/auth/logout",
  databaseRequired,
  async (req, res) => {
    try {
      const token = getCookie(req, COOKIE_NAME);

      if (token) {
        await pool.query(
          "DELETE FROM savnac_sessions WHERE token_hash=$1",
          [hashToken(token)]
        );
      }

      clearSessionCookie(res);

      res.json({ ok: true });
    } catch (error) {
      console.error("Logout failed:", error.message);

      res.status(500).json({
        error: "Could not sign out."
      });
    }
  }
);

// Get chat messages
app.get(
  "/api/chat",
  databaseRequired,
  requireUser,
  async (req, res) => {
    try {
      const room = req.query.room === "private"
        ? "private"
        : "public";

      const result = await pool.query(
        `SELECT id, email, body, room, created_at, display_name
         FROM savnac_messages
         WHERE room=$1
         ORDER BY created_at ASC
         LIMIT 500`,
        [room]
      );

      res.json({
        ok: true,
        messages: result.rows
      });
    } catch (error) {
      console.error("Loading chat failed:", error.message);

      res.status(500).json({
        error: "Could not load messages."
      });
    }
  }
);

// Send chat message
app.post(
  "/api/chat",
  databaseRequired,
  requireUser,
  async (req, res) => {
    try {
      const room = req.body.room === "private"
        ? "private"
        : "public";

      const body = String(req.body.body || req.body.feedback || "").trim();
      const displayName = String(req.body.displayName || req.body.name || "")
        .trim()
        .slice(0, 30);

      if (!body) {
        return res.status(400).json({
          error: "Message cannot be empty."
        });
      }

      if (body.length > 200) {
        return res.status(400).json({
          error: "Message is too long."
        });
      }

      const result = await pool.query(
        `INSERT INTO savnac_messages
         (user_id, email, body, room, display_name)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, user_id, email, body, room, created_at, display_name`,
        [
          req.user.id,
          req.user.email,
          body,
          room,
          displayName || req.user.email.split("@")[0]
        ]
      );

      const message = result.rows[0];

      io.to(room).emit("chatMessage", message);

      res.json({
        ok: true,
        message
      });
    } catch (error) {
      console.error("Sending message failed:", error.message);

      res.status(500).json({
        error: "Could not send message."
      });
    }
  }
);

// Delete all messages in a room.
// Any signed-in user can do this.
app.delete(
  "/api/chat",
  databaseRequired,
  requireUser,
  async (req, res) => {
    try {
      const room = req.body.room === "private"
        ? "private"
        : "public";

      await pool.query(
        "DELETE FROM savnac_messages WHERE room=$1",
        [room]
      );

      io.to(room).emit("chatCleared", { room });

      res.json({
        ok: true
      });
    } catch (error) {
      console.error("Deleting messages failed:", error.message);

      res.status(500).json({
        error: "Could not delete messages."
      });
    }
  }
);

// Socket.IO authentication
io.use(async (socket, next) => {
  try {
    if (!pool) {
      return next(new Error("Database is not configured."));
    }

    const cookies = (socket.handshake.headers.cookie || "").split(";");
    let token = null;

    for (const cookie of cookies) {
      const [key, ...value] = cookie.trim().split("=");

      if (key === COOKIE_NAME) {
        token = decodeURIComponent(value.join("="));
        break;
      }
    }

    const user = await getUserFromToken(token);

    if (!user) {
      return next(new Error("Please sign in first."));
    }

    socket.user = user;
    next();
  } catch (error) {
    console.error("Socket authentication failed:", error.message);
    next(new Error("Authentication failed."));
  }
});

// Socket connections
io.on("connection", (socket) => {
  onlineUsers++;

  io.emit("onlineUsers", onlineUsers);

  // Everyone signed in can join Private Chat.
  socket.join("public");

  socket.on("joinPrivate", () => {
    socket.join("private");
  });

  socket.on("leavePrivate", () => {
    socket.leave("private");
  });

  socket.on("disconnect", () => {
    onlineUsers = Math.max(0, onlineUsers - 1);
    io.emit("onlineUsers", onlineUsers);
  });
});

// Search
app.get(
  "/api/search",
  searchLimiter,
  async (req, res) => {
    try {
      const query = String(req.query.q || "").trim();
      const engine = String(req.query.engine || "duckduckgo").toLowerCase();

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

      const engines = {
        google: `https://www.google.com/search?q=${encodeURIComponent(query)}`,
        brave: `https://search.brave.com/search?q=${encodeURIComponent(query)}`,
        duckduckgo: `https://html.duckduckgo.com/html/?q=${encodeURIComponent(query)}`,
        bing: `https://www.bing.com/search?q=${encodeURIComponent(query)}`,
        yahoo: `https://search.yahoo.com/search?p=${encodeURIComponent(query)}`,
        ecosia: `https://www.ecosia.org/search?q=${encodeURIComponent(query)}`,
        startpage: `https://www.startpage.com/sp/search?query=${encodeURIComponent(query)}`
      };

      const searchUrl = engines[engine] || engines.duckduckgo;

      const response = await fetch(searchUrl, {
        headers: {
          "User-Agent": "Mozilla/5.0 (compatible; SavnacBrowser/1.0)",
          "Accept": "text/html"
        },
        signal: AbortSignal.timeout(12000)
      });

      if (!response.ok) {
        return res.status(502).json({
          error: "Search provider is not responding."
        });
      }

      const html = await response.text();
      const $ = cheerio.load(html);

      const results = [];

      $("a.result__a, a[href]").each((index, element) => {
        if (results.length >= 20) return;

        const title = $(element).text().trim();
        const link = $(element).attr("href");

        if (
          title &&
          link &&
          link.startsWith("http") &&
          !link.includes("duckduckgo.com")
        ) {
          results.push({
            title,
            url: link
          });
        }
      });

      res.json({
        ok: true,
        results,
        provider: engine
      });
    } catch (error) {
      console.error("Search failed:", error.message);

      res.status(502).json({
        error: "Search is temporarily unavailable."
      });
    }
  }
);

// Restricted website proxy
app.get("/site", async (req, res) => {
  try {
    const requestedUrl = String(req.query.url || "");

    let url;

    try {
      url = new URL(requestedUrl);
    } catch {
      return res.status(400).send("Invalid website address.");
    }

    const allowedHosts = [
      "floorheatingonline.com",
      "www.floorheatingonline.com"
    ];

    if (!allowedHosts.includes(url.hostname)) {
      return res.status(403).send("This website is not allowed.");
    }

    if (url.protocol !== "https:") {
      return res.status(403).send("Only HTTPS websites are allowed.");
    }

    const response = await fetch(url.toString(), {
      headers: {
        "User-Agent": "Mozilla/5.0 SavnacBrowser/1.0"
      },
      signal: AbortSignal.timeout(15000)
    });

    if (!response.ok) {
      return res.status(502).send("Website could not be reached.");
    }

    const contentType = response.headers.get("content-type") || "";

    if (!contentType.includes("text/html")) {
      return res.status(415).send("This page type is not supported.");
    }

    const html = await response.text();
    const $ = cheerio.load(html);

    $("base").remove();
    $("script").remove();

    res.type("html").send($.html());
  } catch (error) {
    console.error("Website proxy failed:", error.message);
    res.status(502).send("Website could not be loaded.");
  }
});

// Start server
async function startServer() {
  try {
    await initializeDatabase();
  } catch (error) {
    console.error("Database initialization failed:", error.message);
  }

  server.listen(PORT, "0.0.0.0", () => {
    console.log(`Savnac server running on port ${PORT}`);
    console.log(`Serving website files from: ${PUBLIC_DIR}`);
  });
}

startServer();
