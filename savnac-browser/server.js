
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
app.use(express.static("public"));

let onlineUsers = 0;

io.on("connection", socket => {
  onlineUsers++;
  io.emit("userCount", onlineUsers);

  socket.on("disconnect", () => {
    onlineUsers = Math.max(0, onlineUsers - 1);
    io.emit("userCount", onlineUsers);
  });
});

app.get("/api/health", (req, res) => {
  res.json({ status: "ok", name: "Savnac Browser" });
});

// Supported search engines
const searchEngines = {
  google: {
    url: "https://www.google.com/search?q=",
    selectors: ["div.MjjYud", "div.g"]
  },
  brave: {
    url: "https://search.brave.com/search?q=",
    selectors: [".snippet"]
  },
  duckduckgo: {
    url: "https://html.duckduckgo.com/html/?q=",
    selectors: [".result"]
  },
  bing: {
    url: "https://www.bing.com/search?q=",
    selectors: ["li.b_algo"]
  },
  yahoo: {
    url: "https://search.yahoo.com/search?p=",
    selectors: ["div.dd.algo", ".algo"]
  },
  ecosia: {
    url: "https://www.ecosia.org/search?q=",
    selectors: ["article", ".result"]
  },
  startpage: {
    url: "https://www.startpage.com/sp/search?query=",
    selectors: [".w-gl__result", ".result"]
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

    // Unwrap DuckDuckGo redirect links.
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
    if (results.length >= 10 || !link || !link.length) return;

    const href = link.attr("href");
    const url = cleanResultUrl(href, baseUrl);

    if (!url || seen.has(url)) return;

    const title = link.text().trim();

    if (!title || title.length < 2) return;

    const description = snippet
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
    $(".snippet").each((_, element) => {
      addResult(
        element,
        $(element).find(".snippet-title a, a").first(),
        $(element).find(".snippet-description").first()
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
    $("article, .result").each((_, element) => {
      addResult(
        element,
        $(element).find("a.result-title, h2 a, h3 a, a").first(),
        $(element).find("p").first()
      );
    });
  }

  if (engine === "startpage") {
    $(".w-gl__result, .result").each((_, element) => {
      addResult(
        element,
        $(element).find(
          "a.w-gl__result-title, a.result-title, h2 a, a"
        ).first(),
        $(element).find("p").first()
      );
    });
  }

  return results;
}

async function fetchSearchResults(engine, query) {
  const config = searchEngines[engine];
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
    throw new Error("Search engine returned HTTP " + response.status);
  }

  const type = response.headers.get("content-type") || "";

  if (!type.includes("text/html")) {
    throw new Error("Search engine did not return an HTML page.");
  }

  const html = await response.text();

  if (html.length > 5 * 1024 * 1024) {
    throw new Error("Search response was too large.");
  }

  return extractResults(html, engine, response.url || searchUrl);
}

// Search API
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

    const engine = String(req.query.engine || "duckduckgo")
      .toLowerCase();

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
      // First, try the engine the user selected.
      let results = await fetchSearchResults(engine, query);

      if (results.length > 0) {
        return res.json({
          query,
          engine,
          source: engine,
          fallback: false,
          results,
          count: results.length
        });
      }

      // If the selected engine returns no usable results,
      // try DuckDuckGo as a fallback.
      if (engine !== "duckduckgo") {
        results = await fetchSearchResults("duckduckgo", query);

        if (results.length > 0) {
          return res.json({
            query,
            engine,
            source: "duckduckgo",
            fallback: true,
            results,
            count: results.length
          });
        }
      }

      return res.json({
        query,
        engine,
        source: engine,
        fallback: false,
        results: [],
        count: 0,
        message: "No results were returned. Try another search engine."
      });

    } catch (error) {
      console.error("Search error:", engine, error.message);

      // Try DuckDuckGo if the selected engine failed.
      if (engine !== "duckduckgo") {
        try {
          const results = await fetchSearchResults(
            "duckduckgo",
            query
          );

          return res.json({
            query,
            engine,
            source: "duckduckgo",
            fallback: true,
            results,
            count: results.length
          });
        } catch (fallbackError) {
          console.error(
            "Fallback search error:",
            fallbackError.message
          );
        }
      }

      return res.status(502).json({
        error:
          "Search is temporarily unavailable. The search engine may be blocking automated requests. Try again or choose another engine."
      });
    }
  }
);

// Approved website proxy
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
      const path =
        req.originalUrl.replace(/^\/site/, "") || "/";

      const target = new URL(
        path,
        "https://floorheatingonline.com"
      );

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
        return res.status(502).send(
          "Website could not be loaded."
        );
      }

      const type = (
        response.headers.get("content-type") || ""
      ).toLowerCase();

      const supported =
        /^(text\/html|text\/css|application\/javascript|text\/javascript|image\/|font\/|application\/font|application\/x-font)/.test(type);

      if (!supported) {
        return res.status(415).send(
          "File type not supported."
        );
      }

      const bytes = Buffer.from(
        await response.arrayBuffer()
      );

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
          for (const attr of ["href", "src", "action"]) {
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

server.listen(PORT, "0.0.0.0", () => {
  console.log(
    "Savnac Browser running on port " + PORT
  );
});
