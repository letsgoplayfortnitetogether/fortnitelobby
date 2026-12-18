
import express from "express";
import http from "http";
import { Server } from "socket.io";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import * as cheerio from "cheerio";
import { Pool } from "pg";
import crypto from "crypto";
import path from "path";
import { fileURLToPath } from "url";

// ========================================
// SERVER SETUP
// ========================================

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const PORT = process.env.PORT || 3000;

// Resolve public relative to server.js, not Render's working directory.
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.join(__dirname, "public");

app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));

app.use(express.json({ limit: "20kb" }));

// Serve website files.
app.use(express.static(PUBLIC_DIR));

// Explicit homepage route.
app.get("/", (req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, "index.html"));
});

app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  next();
});

let onlineUsers = 0;

const PRIVATE_CHAT_CODE =
  process.env.PRIVATE_CHAT_CODE || "savnaclive";

// ========================================
// DATABASE
// ========================================

const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: { rejectUnauthorized: false },
      max: 5,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 10000
    })
  : null;

const SESSION_COOKIE = "savnac_session";
const SESSION_DAYS = 14;

let databaseReady = false;

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function cookieValue(req, name) {
  const header = req.headers.cookie || "";

  const item = header
    .split(";")
    .map(x => x.trim())
    .find(x => x.startsWith(name + "="));

  return item
    ? decodeURIComponent(item.slice(name.length + 1))
    : null;
}

function setSessionCookie(res, token) {
  res.cookie(SESSION_COOKIE, token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: SESSION_DAYS * 24 * 60 * 60 * 1000
  });
}

function clearSessionCookie(res) {
  res.clearCookie(SESSION_COOKIE, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/"
  });
}

// ========================================
// CREATE DATABASE TABLES
// ========================================

async function createTables() {
  if (!pool) return;

  await pool.query(`
    CREATE TABLE IF NOT EXISTS savnac_users (
      id BIGSERIAL PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS savnac_sessions (
      token_hash TEXT PRIMARY KEY,
      user_id BIGINT NOT NULL
        REFERENCES savnac_users(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL
    );

    CREATE INDEX IF NOT EXISTS savnac_sessions_expiry_idx
    ON savnac_sessions(expires_at);

    CREATE TABLE IF NOT EXISTS savnac_messages (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL
        REFERENCES savnac_users(id) ON DELETE CASCADE,
      email TEXT NOT NULL,
      body TEXT NOT NULL,
      room TEXT NOT NULL DEFAULT 'public'
        CHECK (room IN ('public','private')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    ALTER TABLE savnac_messages
    ADD COLUMN IF NOT EXISTS display_name TEXT;

    CREATE INDEX IF NOT EXISTS savnac_messages_room_id_idx
    ON savnac_messages(room, id DESC);
  `);

  databaseReady = true;
}

function databaseRequired(req, res, next) {
  if (!pool || !databaseReady) {
    return res.status(503).json({
      error:
        "Savnac database is not connected yet. Check DATABASE_URL in Render and redeploy."
    });
  }

  next();
}

// ========================================
// ACCOUNT AUTHENTICATION
// ========================================

async function currentUser(req) {
  const token = cookieValue(req, SESSION_COOKIE);

  if (!token || !pool) return null;

  const result = await pool.query(
    `SELECT u.id, u.email
     FROM savnac_sessions s
     JOIN savnac_users u ON u.id=s.user_id
     WHERE s.token_hash=$1 AND s.expires_at>NOW()`,
    [hashToken(token)]
  );

  return result.rows[0] || null;
}

async function requireUser(req, res, next) {
  try {
    const user = await currentUser(req);

    if (!user) {
      return res.status(401).json({
        error: "Please sign in to continue."
      });
    }

    req.user = user;
    next();
  } catch (error) {
    console.error("Session lookup failed:", error.message);

    res.status(500).json({
      error: "Could not verify your sign-in."
    });
  }
}

function passwordHash(
  password,
  salt = crypto.randomBytes(16).toString("hex")
) {
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function passwordMatches(password, stored) {
  try {
    const [salt, expectedHex] = stored.split(":");

    const actual = Buffer.from(
      passwordHash(password, salt).split(":")[1],
      "hex"
    );

    const expected = Buffer.from(expectedHex, "hex");

    return (
      actual.length === expected.length &&
      crypto.timingSafeEqual(actual, expected)
    );
  } catch {
    return false;
  }
}

async function issueSession(userId, res) {
  const token = crypto.randomBytes(32).toString("hex");

  await pool.query(
    `INSERT INTO savnac_sessions(token_hash,user_id,expires_at)
     VALUES($1,$2,NOW()+INTERVAL '${SESSION_DAYS} days')`,
    [hashToken(token), userId]
  );

  setSessionCookie(res, token);
}

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false
});

// ========================================
// ACCOUNT REGISTRATION
// ========================================

app.post(
  "/api/auth/register",
  authLimiter,
  databaseRequired,
  async (req, res) => {
    try {
      const email = String(req.body.email || "")
        .trim()
        .toLowerCase();

      const password = String(req.body.password || "");

      if (
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
        email.length > 254
      ) {
        return res.status(400).json({
          error: "Enter a valid email address."
        });
      }

      if (password.length < 8 || password.length > 128) {
        return res.status(400).json({
          error: "Password must be between 8 and 128 characters."
        });
      }

      const result = await pool.query(
        `INSERT INTO savnac_users(email,password_hash)
         VALUES($1,$2)
         RETURNING id,email`,
        [email, passwordHash(password)]
      );

      await issueSession(result.rows[0].id, res);

      res.status(201).json({
        user: result.rows[0]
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

// ========================================
// ACCOUNT LOGIN
// ========================================

app.post(
  "/api/auth/login",
  authLimiter,
  databaseRequired,
  async (req, res) => {
    try {
      const email = String(req.body.email || "")
        .trim()
        .toLowerCase();

      const password = String(req.body.password || "");

      const result = await pool.query(
        `SELECT id,email,password_hash
         FROM savnac_users
         WHERE email=$1`,
        [email]
      );

      const user = result.rows[0];

      if (
        !user ||
        !passwordMatches(password, user.password_hash)
      ) {
        return res.status(401).json({
          error: "Incorrect email or password."
        });
      }

      await issueSession(user.id, res);

      res.json({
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

// ========================================
// CURRENT ACCOUNT
// ========================================

app.get(
  "/api/auth/me",
  databaseRequired,
  requireUser,
  (req, res) => {
    res.json({ user: req.user });
  }
);

// ========================================
// LOGOUT
// ========================================

app.post(
  "/api/auth/logout",
  databaseRequired,
  async (req, res) => {
    try {
      const token = cookieValue(req, SESSION_COOKIE);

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

// ========================================
// CHAT: LOAD MESSAGES
// ========================================

app.get(
  "/api/chat",
  databaseRequired,
  requireUser,
  async (req, res) => {
    try {
      const room =
        req.query.room === "private" ? "private" : "public";

      if (
        room === "private" &&
        req.query.code !== PRIVATE_CHAT_CODE
      ) {
        return res.status(403).json({
          error: "Private room code is incorrect."
        });
      }

      const result = await pool.query(
        `SELECT id,email,display_name,body,room,created_at
         FROM (
           SELECT id,email,display_name,body,room,created_at
           FROM savnac_messages
           WHERE room=$1
           ORDER BY id DESC
           LIMIT 100
         ) recent
         ORDER BY id ASC`,
        [room]
      );

      res.json({
        messages: result.rows.map(m => ({
          id: m.id,
          name: m.display_name || m.email.split("@")[0],
          feedback: m.body,
          time: new Date(m.created_at).toLocaleTimeString([], {
            hour: "2-digit",
            minute: "2-digit"
          }),
          private: m.room === "private"
        }))
      });
    } catch (error) {
      console.error("Chat load failed:", error.message);

      res.status(500).json({
        error: "Could not load messages."
      });
    }
  }
);

// ========================================
// CHAT: SEND MESSAGE
// ========================================

app.post(
  "/api/chat",
  databaseRequired,
  requireUser,
  async (req, res) => {
    try {
      const body = String(req.body.message || "").trim();
      const name = String(req.body.name || "").trim();

      const room =
        req.body.room === "private" ? "private" : "public";

      if (!body || body.length > 500) {
        return res.status(400).json({
          error: "Messages must be between 1 and 500 characters."
        });
      }

      if (!name || name.length > 30) {
        return res.status(400).json({
          error: "Your chat name must be between 1 and 30 characters."
        });
      }

      if (
        room === "private" &&
        req.body.code !== PRIVATE_CHAT_CODE
      ) {
        return res.status(403).json({
          error: "Private room code is incorrect."
        });
      }

      const result = await pool.query(
        `INSERT INTO savnac_messages
         (user_id,email,display_name,body,room)
         VALUES($1,$2,$3,$4,$5)
         RETURNING id,email,display_name,body,room,created_at`,
        [
          req.user.id,
          req.user.email,
          name,
          body,
          room
        ]
      );

      const m = result.rows[0];

      const message = {
        id: m.id,
        name: m.display_name,
        feedback: m.body,
        time: new Date(m.created_at).toLocaleTimeString([], {
          hour: "2-digit",
          minute: "2-digit"
        }),
        private: m.room === "private"
      };

      io.to(room).emit("chatMessage", message);

      res.status(201).json({ message });
    } catch (error) {
      console.error("Chat send failed:", error.message);

      res.status(500).json({
        error: "Could not send message."
      });
    }
  }
);

// ========================================
// CHAT: DELETE MESSAGES
// Only the configured admin email can delete.
// ========================================

app.delete(
  "/api/chat",
  databaseRequired,
  requireUser,
  async (req, res) => {
    try {
      const adminEmail = String(process.env.ADMIN_EMAIL || "")
        .trim()
        .toLowerCase();

      if (
        !adminEmail ||
        req.user.email.toLowerCase() !== adminEmail
      ) {
        return res.status(403).json({
          error: "Admin access required."
        });
      }

      const room =
        req.body.room === "private" ? "private" : "public";

      if (
        room === "private" &&
        req.body.code !== PRIVATE_CHAT_CODE
      ) {
        return res.status(403).json({
          error: "Private room code is incorrect."
        });
      }

      await pool.query(
        "DELETE FROM savnac_messages WHERE room=$1",
        [room]
      );

      io.to(room).emit("chatCleared", { room });

      res.json({ ok: true });
    } catch (error) {
      console.error("Chat delete failed:", error.message);

      res.status(500).json({
        error: "Could not delete messages."
      });
    }
  }
);

// ========================================
// SOCKET.IO AUTHENTICATION
// ========================================

io.use(async (socket, next) => {
  try {
    const token = (socket.handshake.headers.cookie || "")
      .split(";")
      .map(x => x.trim())
      .find(x => x.startsWith(SESSION_COOKIE + "="));

    if (!token || !pool) {
      return next(new Error("Sign in required"));
    }

    const raw = decodeURIComponent(
      token.slice(SESSION_COOKIE.length + 1)
    );

    const result = await pool.query(
      `SELECT user_id
       FROM savnac_sessions
       WHERE token_hash=$1 AND expires_at>NOW()`,
      [hashToken(raw)]
    );

    if (!result.rows.length) {
      return next(new Error("Sign in required"));
    }

    socket.userId = result.rows[0].user_id;

    next();
  } catch (error) {
    console.error("Socket authentication failed:", error.message);

    next(new Error("Could not authenticate socket"));
  }
});

// ========================================
// SOCKET.IO CHAT ROOMS
// ========================================

io.on("connection", socket => {
  socket.join("public");

  socket.on("joinPrivate", code => {
    if (code === PRIVATE_CHAT_CODE) {
      socket.join("private");
    }
  });

  socket.on("leavePrivate", () => {
    socket.leave("private");
  });

  onlineUsers++;

  io.emit("userCount", onlineUsers);

  socket.on("disconnect", () => {
    onlineUsers = Math.max(0, onlineUsers - 1);

    io.emit("userCount", onlineUsers);
  });
});

// ========================================
// HEALTH CHECK
// ========================================

app.get("/api/health", (req, res) => {
  res.json({
    status: "ok",
    name: "Savnac Browser"
  });
});

// ========================================
// SEARCH ENGINES
// ========================================

const searchEngines = {
  google: {
    url: "https://www.google.com/search?q="
  },
  brave: {
    url: "https://search.brave.com/search?q="
  },
  duckduckgo: {
    url: "https://html.duckduckgo.com/html/?q="
  },
  bing: {
    url: "https://www.bing.com/search?q="
  },
  yahoo: {
    url: "https://search.yahoo.com/search?p="
  },
  ecosia: {
    url: "https://www.ecosia.org/search?q="
  },
  startpage: {
    url: "https://www.startpage.com/sp/search?query="
  }
};

const blockedHosts = [
  "google.com",
  "bing.com",
  "search.brave.com",
  "brave.com",
  "duckduckgo.com",
  "search.yahoo.com",
  "yahoo.com",
  "ecosia.org",
  "startpage.com"
];

function cleanResultUrl(href, baseUrl) {
  if (!href) return null;

  try {
    let url = new URL(href, baseUrl);

    const redirect = url.searchParams.get("uddg");

    if (redirect) {
      url = new URL(redirect);
    }

    if (!["http:", "https:"].includes(url.protocol)) {
      return null;
    }

    if (
      blockedHosts.some(host =>
        url.hostname === host ||
        url.hostname.endsWith("." + host)
      )
    ) {
      return null;
    }

    return url.href;
  } catch {
    return null;
  }
}

function extractResults(html, engine, baseUrl) {
  const $ = cheerio.load(html);

  const results = [];
  const seen = new Set();

  function addResult(element, link, snippet) {
    if (results.length >= 10 || !link || !link.length) {
      return;
    }

    const href = link.attr("href");
    const url = cleanResultUrl(href, baseUrl);

    if (!url || seen.has(url)) {
      return;
    }

    const title = link.text().trim();

    if (!title || title.length < 2) {
      return;
    }

    const description =
      snippet && snippet.length
        ? snippet.text().trim()
        : $(element).text().trim();

    seen.add(url);

    results.push({
      title: title.slice(0, 250),
      url,
      snippet: description.slice(0, 600)
    });
  }

  if (engine === "duckduckgo") {
    $(".result").each((_, element) => {
      addResult(
        element,
        $(element).find(".result__a").first(),
        $(element).find(".result__snippet").first()
      );
    });
  }

  if (engine === "bing") {
    $("li.b_algo").each((_, element) => {
      addResult(
        element,
        $(element).find("h2 a").first(),
        $(element).find("p").first()
      );
    });
  }

  if (engine === "google") {
    $("div.MjjYud, div.g").each((_, element) => {
      const link = $(element)
        .find("a")
        .filter((_, a) => $(a).find("h3").length > 0)
        .first();

      addResult(
        element,
        link,
        $(element).find(".VwiC3b").first()
      );
    });
  }

  if (engine === "brave") {
    $(".snippet, .snippet-content, .snippet[data-type]")
      .each((_, element) => {
        const link = $(element)
          .find(".snippet-title a, a[href]")
          .filter((_, a) => $(a).text().trim().length > 1)
          .first();

        addResult(
          element,
          link,
          $(element)
            .find(".snippet-description, .snippet-description-text, p")
            .first()
        );
      });
  }

  if (engine === "yahoo") {
    $("div.dd.algo, .algo").each((_, element) => {
      addResult(
        element,
        $(element).find("h3 a").first(),
        $(element).find(".compText, p").first()
      );
    });
  }

  if (engine === "ecosia") {
    $("article, .result, .web-result").each((_, element) => {
      const link = $(element)
        .find("a.result-title, h2 a, h3 a, a[href]")
        .filter((_, a) => $(a).text().trim().length > 1)
        .first();

      addResult(
        element,
        link,
        $(element).find("p, .description").first()
      );
    });
  }

  if (engine === "startpage") {
    $(".w-gl__result, .result, .result-item")
      .each((_, element) => {
        const link = $(element)
          .find("a.w-gl__result-title, a.result-title, h2 a, a[href]")
          .filter((_, a) => $(a).text().trim().length > 1)
          .first();

        addResult(
          element,
          link,
          $(element).find("p, .description").first()
        );
      });
  }

  return results;
}

async function fetchSearchResults(engine, query) {
  const config = searchEngines[engine];

  if (!config) {
    throw new Error("Unsupported search engine.");
  }

  const searchUrl = config.url + encodeURIComponent(query);

  const response = await fetch(searchUrl, {
    redirect: "follow",
    headers: {
      "User-Agent":
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
      "Accept":
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      "Accept-Language": "en-US,en;q=0.9"
    },
    signal: AbortSignal.timeout(15000)
  });

  if (!response.ok) {
    throw new Error(
      "Search engine returned HTTP " + response.status
    );
  }

  const type = response.headers.get("content-type") || "";

  if (!type.includes("text/html")) {
    throw new Error("Search engine did not return HTML.");
  }

  const html = await response.text();

  if (html.length > 5 * 1024 * 1024) {
    throw new Error("Search response was too large.");
  }

  return extractResults(
    html,
    engine,
    response.url || searchUrl
  );
}

async function searchWithFallback(selectedEngine, query) {
  const enginesToTry = [
    selectedEngine,
    "google",
    "bing",
    "duckduckgo"
  ];

  const tried = new Set();

  for (const engine of enginesToTry) {
    if (tried.has(engine)) continue;

    tried.add(engine);

    try {
      console.log("Searching with:", engine);

      const results = await fetchSearchResults(
        engine,
        query
      );

      if (results.length > 0) {
        return {
          source: engine,
          fallback: engine !== selectedEngine,
          results
        };
      }
    } catch (error) {
      console.error(
        engine + " search failed:",
        error.message
      );
    }
  }

  return {
    source: selectedEngine,
    fallback: false,
    results: []
  };
}

// ========================================
// SEARCH API
// ========================================

app.get(
  "/api/search",
  rateLimit({
    windowMs: 60000,
    limit: 30,
    standardHeaders: true,
    legacyHeaders: false
  }),
  async (req, res) => {
    const query = String(req.query.q || "")
      .trim()
      .slice(0, 180);

    const engine = String(
      req.query.engine || "duckduckgo"
    ).toLowerCase();

    if (!query) {
      return res.status(400).json({
        error: "Enter something to search."
      });
    }

    if (!searchEngines[engine]) {
      return res.status(400).json({
        error: "That search engine is not supported."
      });
    }

    try {
      const search = await searchWithFallback(
        engine,
        query
      );

      if (search.results.length > 0) {
        return res.json({
          query,
          engine,
          source: search.source,
          fallback: search.fallback,
          results: search.results,
          count: search.results.length
        });
      }

      res.json({
        query,
        engine,
        source: search.source,
        fallback: false,
        results: [],
        count: 0,
        message:
          "No results were returned. Try again or choose another search engine."
      });
    } catch (error) {
      console.error("Search API failed:", error.message);

      res.status(500).json({
        error: "Search is temporarily unavailable."
      });
    }
  }
);

// ========================================
// APPROVED WEBSITE PROXY
// ========================================

const allowedHosts = new Set([
  "floorheatingonline.com",
  "www.floorheatingonline.com"
]);

app.get(
  ["/site", "/site/*"],
  rateLimit({
    windowMs: 60000,
    limit: 30
  }),
  async (req, res) => {
    try {
      const requestPath =
        req.originalUrl.replace(/^\/site/, "") || "/";

      const target = new URL(
        requestPath,
        "https://floorheatingonline.com"
      );

      if (
        target.protocol !== "https:" ||
        !allowedHosts.has(target.hostname)
      ) {
        return res.status(403).send(
          "Website not approved."
        );
      }

      const response = await fetch(target, {
        redirect: "manual",
        headers: {
          "User-Agent": "Mozilla/5.0 SavnacBrowser/1.0",
          "Accept": req.get("accept") || "*/*"
        },
        signal: AbortSignal.timeout(20000)
      });

      if (
        response.status >= 300 &&
        response.status < 400
      ) {
        const location = response.headers.get("location");

        if (!location) {
          return res.status(502).send(
            "Invalid redirect."
          );
        }

        const next = new URL(location, target);

        if (
          next.protocol !== "https:" ||
          !allowedHosts.has(next.hostname)
        ) {
          return res.status(403).send(
            "Redirect blocked."
          );
        }

        return res.redirect(
          302,
          "/site" + next.pathname + next.search
        );
      }

      if (!response.ok) {
        return res.status(502).send(
          "Website could not be loaded."
        );
      }

      const type = (
        response.headers.get("content-type") || ""
      ).toLowerCase();

      const supported =
        /^(text\/html|text\/css|application\/javascript|text\/javascript|image\/|font\/|application\/font|application\/x-font)/.test(
          type
        );

      if (!supported) {
        return res.status(415).send(
          "File type not supported."
        );
      }

      const bytes = Buffer.from(
        await response.arrayBuffer()
      );

      if (bytes.length > 8 * 1024 * 1024) {
        return res.status(413).send(
          "File is too large."
        );
      }

      res.set(
        "X-Content-Type-Options",
        "nosniff"
      );

      res.set("Cache-Control", "no-store");

      if (type.includes("text/html")) {
        const $ = cheerio.load(
          bytes.toString("utf8")
        );

        $("base").remove();

        $("head").prepend(
          '<base href="/site/">'
        );

        const rewrite = value => {
          if (
            !value ||
            value.startsWith("#") ||
            /^(data:|blob:|mailto:|tel:|javascript:)/i.test(
              value
            )
          ) {
            return value;
          }

          try {
            const url = new URL(value, target);

            if (
              url.protocol === "https:" &&
              allowedHosts.has(url.hostname)
            ) {
              return (
                "/site" +
                url.pathname +
                url.search +
                url.hash
              );
            }
          } catch {}

          return value;
        };

        $(
          "a[href], link[href], script[src], img[src], source[src], form[action]"
        ).each((_, el) => {
          for (const attr of [
            "href",
            "src",
            "action"
          ]) {
            const value = $(el).attr(attr);

            if (value) {
              $(el).attr(attr, rewrite(value));
            }
          }
        });

        return res.type("html").send($.html());
      }

      res.set("Content-Type", type);
      res.send(bytes);

    } catch (error) {
      console.error("Proxy error:", error);

      res.status(502).send(
        "Savnac could not load this page."
      );
    }
  }
);

// ========================================
// START SERVER
// ========================================

server.listen(PORT, "0.0.0.0", async () => {
  console.log(
    "Savnac Browser running on port " + PORT
  );

  console.log(
    "Serving website files from: " + PUBLIC_DIR
  );

  if (!pool) {
    console.error(
      "DATABASE_URL is missing. Account and chat APIs are disabled."
    );
    return;
  }

  try {
    await createTables();

    console.log(
      "Savnac PostgreSQL tables are ready."
    );
  } catch (error) {
    databaseReady = false;

    console.error(
      "Database setup failed:",
      error.message
    );
  }
});

// ========================================
// DATABASE ERROR HANDLING
// ========================================

if (pool) {
  pool.on("error", error => {
    console.error(
      "Unexpected database error:",
      error.message
    );
  });
}
