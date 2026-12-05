
import express from "express";
import http from "http";
import { Server } from "socket.io";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import * as cheerio from "cheerio";

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const PORT = process.env.PORT || 3000;

app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));

// Serve Savnac's website files
app.use(express.static("public"));

// Visitor counter
let onlineUsers = 0;

io.on("connection", (socket) => {
  onlineUsers++;
  io.emit("userCount", onlineUsers);

  socket.on("disconnect", () => {
    onlineUsers = Math.max(0, onlineUsers - 1);
    io.emit("userCount", onlineUsers);
  });
});

// Health check for Render
app.get("/api/health", (req, res) => {
  res.json({ status: "ok", name: "Savnac Browser" });
});

// Search
app.get("/api/search", rateLimit({
  windowMs: 60000,
  limit: 30
}), async (req, res) => {
  const q = String(req.query.q || "").trim().slice(0, 180);

  if (!q) {
    return res.status(400).json({
      error: "Enter something to search."
    });
  }

  try {
    const response = await fetch(
      "https://api.duckduckgo.com/?q=" +
      encodeURIComponent(q) +
      "&format=json&no_html=1&skip_disambig=1",
      { signal: AbortSignal.timeout(15000) }
    );

    if (!response.ok) throw new Error("Search unavailable");

    const data = await response.json();
    const results = [];

    if (data.AbstractText && data.AbstractURL) {
      results.push({
        title: data.Heading || q,
        url: data.AbstractURL,
        snippet: data.AbstractText
      });
    }

    function collectTopics(topics) {
      for (const item of topics || []) {
        if (results.length >= 10) return;

        if (item.Topics) {
          collectTopics(item.Topics);
        } else if (item.Text && item.FirstURL) {
          results.push({
            title: item.Text.split(" - ")[0],
            url: item.FirstURL,
            snippet: item.Text
          });
        }
      }
    }

    collectTopics(data.RelatedTopics);
    res.json({ query: q, results });

  } catch (error) {
    console.error("Search error:", error);
    res.status(502).json({
      error: "Search is temporarily unavailable."
    });
  }
});

// Approved website proxy
const allowedHosts = new Set([
  "floorheatingonline.com",
  "www.floorheatingonline.com"
]);

app.get(["/site", "/site/*"], rateLimit({
  windowMs: 60000,
  limit: 30
}), async (req, res) => {
  try {
    const path = req.originalUrl.replace(/^\/site/, "") || "/";
    const target = new URL(path, "https://floorheatingonline.com");

    if (
      target.protocol !== "https:" ||
      !allowedHosts.has(target.hostname)
    ) {
      return res.status(403).send("Website not approved.");
    }

    const response = await fetch(target, {
      redirect: "manual",
      headers: {
        "User-Agent": "Mozilla/5.0 SavnacBrowser/1.0",
        "Accept": req.get("accept") || "*/*"
      },
      signal: AbortSignal.timeout(20000)
    });

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get("location");

      if (!location) {
        return res.status(502).send("Invalid redirect.");
      }

      const next = new URL(location, target);

      if (
        next.protocol !== "https:" ||
        !allowedHosts.has(next.hostname)
      ) {
        return res.status(403).send("Redirect blocked.");
      }

      return res.redirect(
        302,
        "/site" + next.pathname + next.search
      );
    }

    if (!response.ok) {
      return res.status(502).send("Website could not be loaded.");
    }

    const type = (
      response.headers.get("content-type") || ""
    ).toLowerCase();

    const supported =
      /^(text\/html|text\/css|application\/javascript|text\/javascript|image\/|font\/|application\/font|application\/x-font)/.test(type);

    if (!supported) {
      return res.status(415).send("File type not supported.");
    }

    const bytes = Buffer.from(await response.arrayBuffer());

    if (bytes.length > 8 * 1024 * 1024) {
      return res.status(413).send("File is too large.");
    }

    res.set("X-Content-Type-Options", "nosniff");
    res.set("Cache-Control", "no-store");

    if (type.includes("text/html")) {
      const $ = cheerio.load(bytes.toString("utf8"));

      $("base").remove();
      $("head").prepend('<base href="/site/">');

      const rewrite = value => {
        if (
          !value ||
          value.startsWith("#") ||
          /^(data:|blob:|mailto:|tel:|javascript:)/i.test(value)
        ) return value;

        try {
          const url = new URL(value, target);

          if (
            url.protocol === "https:" &&
            allowedHosts.has(url.hostname)
          ) {
            return "/site" +
              url.pathname +
              url.search +
              url.hash;
          }
        } catch {}

        return value;
      };

      $("a[href], link[href], script[src], img[src], source[src], form[action]").each((_, el) => {
        for (const attr of ["href", "src", "action"]) {
          const value = $(el).attr(attr);
          if (value) $(el).attr(attr, rewrite(value));
        }
      });

      return res.type("html").send($.html());
    }

    res.set("Content-Type", type);
    res.send(bytes);

  } catch (error) {
    console.error("Proxy error:", error);
    res.status(502).send("Savnac could not load this page.");
  }
});

// Start server
server.listen(PORT, "0.0.0.0", () => {
  console.log("Savnac Browser running on port " + PORT);
});
