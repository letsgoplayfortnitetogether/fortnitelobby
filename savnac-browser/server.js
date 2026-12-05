
import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";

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
    return res.status(400).json({
      error: "Enter something to search."
    });
  }

  try {
    const url = "https://api.duckduckgo.com/?q=" +
      encodeURIComponent(q) +
      "&format=json&no_html=1&skip_disambig=1";

    const response = await fetch(url, {
      headers: {
        "User-Agent": "SavnacBrowser/1.0"
      },
      signal: AbortSignal.timeout(15000)
    });

    if (!response.ok) {
      throw new Error("DuckDuckGo returned HTTP " + response.status);
    }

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

    res.json({
      query: q,
      results
    });

  } catch (error) {
    console.error("DuckDuckGo API error:", error);

    res.status(502).json({
      error: "Free search is temporarily unavailable. Try again."
    });
  }
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Savnac Browser running on port ${PORT}`);
});
