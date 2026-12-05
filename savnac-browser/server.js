
import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import * as cheerio from "cheerio";

const app = express();
const PORT = process.env.PORT || 3000;

app.set("trust proxy", 1);

app.use(helmet({
  contentSecurityPolicy: false
}));

app.use(express.static("public"));

app.get("/api/health", (req, res) => {
  res.json({ status: "ok", name: "Savnac Browser" });
});

app.get("/api/search", rateLimit({
  windowMs: 60000,
  limit: 30
}), async (req, res) => {
  const q = String(req.query.q || "").trim().slice(0, 180);

  if (!q) {
    return res.status(400).json({ error: "Enter something to search." });
  }

  try {
    const url = "https://lite.duckduckgo.com/lite/?q=" +
      encodeURIComponent(q);

    const response = await fetch(url, {
      headers: {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml",
        "Accept-Language": "en-US,en;q=0.9"
      },
      signal: AbortSignal.timeout(20000)
    });

    if (!response.ok) {
      throw new Error("DuckDuckGo returned HTTP " + response.status);
    }

    const html = await response.text();
    const $ = cheerio.load(html);
    const results = [];

    $("a.result-link").each((i, el) => {
      if (results.length >= 10) return;

      const title = $(el).text().trim();
      let href = $(el).attr("href");

      if (!title || !href) return;

      try {
        const parsed = new URL(href, "https://lite.duckduckgo.com");

        if (parsed.hostname.endsWith("duckduckgo.com")) {
          const destination = parsed.searchParams.get("uddg");
          if (destination) href = destination;
        } else {
          href = parsed.href;
        }

        if (!/^https?:\/\//i.test(href)) return;

        const row = $(el).closest("tr");
        const snippet =
          row.find(".result-snippet").text().trim() ||
          row.next("tr").find(".result-snippet").text().trim();

        results.push({ title, url: href, snippet });
      } catch {
        // Skip invalid result links
      }
    });

    console.log(`DuckDuckGo Lite returned ${results.length} results`);

    res.json({ query: q, results });

  } catch (error) {
    console.error("DuckDuckGo Lite error:", error);
    console.error("Connection details:", error.cause);

    res.status(502).json({
      error: "DuckDuckGo Lite could not be reached. Please try again."
    });
  }
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Savnac Browser running on port ${PORT}`);
});
