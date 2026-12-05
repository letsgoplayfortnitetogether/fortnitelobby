
import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import * as cheerio from "cheerio";

const app = express();
const PORT = process.env.PORT || 3000;

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.static("public"));

app.get("/api/health", (req, res) => {
  res.json({ status: "ok", name: "Savnac Browser" });
});

app.get("/api/search", rateLimit({
  windowMs: 60 * 1000,
  limit: 30
}), async (req, res) => {
  const q = String(req.query.q || "").trim().slice(0, 180);

  if (!q) {
    return res.status(400).json({ error: "Enter something to search." });
  }

  try {
    const response = await fetch(
      "https://html.duckduckgo.com/html/?q=" + encodeURIComponent(q),
      { headers: { "User-Agent": "Mozilla/5.0 SavnacBrowser/1.0" },
        signal: AbortSignal.timeout(10000) }
    );

    if (!response.ok) throw new Error("Search provider unavailable");

    const html = await response.text();
    const $ = cheerio.load(html);
    const results = [];

    $(".result").each((i, el) => {
      if (results.length >= 10) return;

      const title = $(el).find(".result__a").text().trim();
      const url = $(el).find(".result__a").attr("href");
      const snippet = $(el).find(".result__snippet").text().trim();

      if (title && url && /^https?:\/\//i.test(url)) {
        results.push({ title, url, snippet });
      }
    });

    res.json({ query: q, results });
  } catch (error) {
    console.error("Search error:", error.message);
    res.status(502).json({ error: "Search is temporarily unavailable. Try again." });
  }
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Savnac Browser running on port ${PORT}`);
});
