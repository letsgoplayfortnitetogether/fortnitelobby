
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
      error: "Database is not configured. Add DATABASE_URL in Render environment variables."
    });
  }

  next();
}

async function initializeDatabase() {
  if (!pool) {
    console.error("DATABASE_URL is missing. Account and chat APIs will be unavailable.");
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

  console.log("Savnac database tables are ready.");
}

// -------------------- AUTHENTICATION HELPERS --------------------

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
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
      return decodeURIComponent(value);
    }
  }

  return null;
}

function setSessionCookie(res, token) {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";

  res.setHeader(
    "Set-Cookie",
    `savnac_session=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=2592000${secure}`
  );
}

function clearSessionCookie(res) {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";

  res.setHeader(
    "Set-Cookie",
    `savnac_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0${secure}`
  );
}

async function getUserFromToken(token) {
  if (!pool || !token) return null;

  const tokenHash = hashToken(token);

  const result = await pool.query(
    `SELECT u.id, u.email
     FROM savnac_sessions s
     JOIN savnac_users u ON u.id = s.user_id
     WHERE s.token_hash = $1
       AND s.expires_at > NOW()
     LIMIT 1`,
    [tokenHash]
  );

  return result.rows[0] || null;
}

async function requireUser(req, res, next) {
  try {
    const token = getCookie(req, "savnac_session");
    const user = await getUserFromToken(token);

    if (!user) {
      return res.status(401).json({
        error: "Please sign in to use Savnac Chat."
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
      const email = String(req.body.email || "").trim().toLowerCase();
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
      const email = String(req.body.email || "").trim().toLowerCase();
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
    feedback: message.body,
    time: new Date(message.created_at).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit"
    }),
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

      const messages = result.rows
        .reverse()
        .map(formatMessage);

      res.json({
        ok: true,
        messages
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

      if (!body) {
        return res.status(400).json({
          error: "Write a message first."
        });
      }

      if (body.length > 200) {
        return res.status(400).json({
          error: "Messages must be 200 characters or fewer."
        });
      }

      if (!displayName) {
        return res.status(400).json({
          error: "Enter a chat name."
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
          displayName || "Savnac User",
          body,
          room
        ]
      );

      const message = formatMessage(result.rows[0]);

      // Send the new message to everyone in the correct room.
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

// -------------------- DELETE CHAT MESSAGES --------------------

async function clearChatRoom(room) {
  await pool.query(
    "DELETE FROM savnac_messages WHERE room = $1",
    [room]
  );

  // Tell every connected user in this room to clear their display.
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

      res.json({
        ok: true,
        room
      });

    } catch (error) {
      console.error("Clearing chat failed:", error.message);

      res.status(500).json({
        error: "Could not clear messages."
      });
    }
  }
);

// Compatibility with pages using DELETE /api/chat.
app.delete(
  "/api/chat",
  databaseRequired,
  requireUser,
  async (req, res) => {
    try {
      const room = cleanRoom(req.body.room);

      await clearChatRoom(room);

      res.json({
        ok: true,
        room
      });

    } catch (error) {
      console.error("Deleting chat messages failed:", error.message);

      res.status(500).json({
        error: "Could not delete messages."
      });
    }
  }
);

// -------------------- SOCKET.IO AUTHENTICATION --------------------

io.use(async (socket, next) => {
  try {
    const cookieHeader = socket.handshake.headers.cookie || "";

    const match = cookieHeader.match(
      /(?:^|;\s*)savnac_session=([^;]+)/
    );

    const token = match
      ? decodeURIComponent(match[1])
      : null;

    const user = await getUserFromToken(token);

    if (!user) {
      return next(new Error("Please sign in to use chat."));
    }

    socket.user = user;

    next();

  } catch (error) {
    console.error("Socket authentication failed:", error.message);

    next(new Error("Could not authenticate chat connection."));
  }
});

// -------------------- SOCKET.IO CHAT ROOMS --------------------

io.on("connection", (socket) => {
  console.log("Chat user connected:", socket.user.email);

  // Every connected user starts in public chat.
  socket.join("public");

  // Explicitly join public chat.
  socket.on("joinPublic", () => {
    socket.leave("private");
    socket.join("public");

    socket.emit("publicJoined");
  });

  // Any authenticated user can join private chat.
  socket.on("joinPrivate", () => {
    socket.leave("public");
    socket.join("private");

    socket.emit("privateJoined");
  });

  // Return to public chat.
  socket.on("leavePrivate", () => {
    socket.leave("private");
    socket.join("public");

    socket.emit("publicJoined");
  });

  socket.on("disconnect", () => {
    console.log("Chat user disconnected:", socket.user.email);
  });
});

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

app.get("/api/health", (req, res) => {
  res.json({
    ok: true,
    service: "Savnac Browser",
    databaseConfigured: Boolean(pool)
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
