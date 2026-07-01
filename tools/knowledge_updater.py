# -*- coding: utf-8 -*-
"""knowledge_updater.py — self-improving knowledge pipeline for the
`opensource-dependency-risk-audit` skill.

Pipeline (per CLAUDE.md / SECOND-KNOWLEDGE-BRAIN.md):
  1. crawl4ai  -> fetch authoritative domain pages (optional; no-op if absent)
  2. WebSearch -> ArXiv Atom API for cs.SE / cs.CR + domain registries
  3. parse     -> title, authors, date, DOI/URL, abstract, key findings
  4. score     -> recency (2-year decay) + domain-keyword relevance density
  5. dedupe    -> skip entries already present (URL/DOI SHA-1 hash)
  6. append    -> scored, date-stamped rows to SECOND-KNOWLEDGE-BRAIN.md

Designed to degrade gracefully: if crawl4ai or the network is unavailable it
logs and no-ops rather than corrupting the brain. Recommended schedule: weekly
cron. Invoke via ``python -m tools.cli knowledge`` or ``python -m tools.knowledge_updater``.
"""
from __future__ import annotations

import datetime
import hashlib
import os
import re
import urllib.parse
import urllib.request
from typing import Dict, Iterable, List, Optional

BRAIN = os.path.join(os.path.dirname(__file__), "..", "SECOND-KNOWLEDGE-BRAIN.md")

ARXIV_CATEGORIES = ["cs.SE", "cs.CR"]
SEARCH_QUERIES = [
    "software supply chain security SBOM",
    "open source dependency vulnerability propagation",
    "license compliance copyleft analysis",
    "dependency confusion typosquatting",
]
DOMAINS = ["osv.dev", "nvd.nist.gov", "spdx.org", "openssf.org"]
KEYWORDS = sorted({w.lower() for q in SEARCH_QUERIES for w in q.split()})

# Evidence tiers (per SECOND-KNOWLEDGE-BRAIN.md), used in the relevance score.
EVIDENCE_TIERS = ["systematic review", "meta-analysis", "benchmark", "cohort",
                  "field study", "empirical", "case study", "expert opinion", "blog"]


# --------------------------------------------------------------------------- #
# Hashing / dedupe
# --------------------------------------------------------------------------- #
def _hash(s: str) -> str:
    return hashlib.sha1(s.encode("utf-8", "ignore")).hexdigest()[:12]


def _existing_hashes() -> set:
    if not os.path.exists(BRAIN):
        return set()
    with open(BRAIN, encoding="utf-8") as f:
        txt = f.read()
    return set(re.findall(r"<!--h:([0-9a-f]{12})-->", txt))


# --------------------------------------------------------------------------- #
# ArXiv fetch
# --------------------------------------------------------------------------- #
def fetch_arxiv(category: str, max_results: int = 15,
                since: Optional[str] = None) -> List[Dict[str, str]]:
    """Query the ArXiv Atom API for a category. Returns list of entry dicts."""
    base = "http://export.arxiv.org/api/query"
    url = base + "?" + urllib.parse.urlencode({
        "search_query": "cat:" + category,
        "sortBy": "submittedDate", "sortOrder": "descending",
        "max_results": max_results,
    })
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            data = r.read().decode("utf-8", "ignore")
    except Exception as e:  # graceful degradation
        print("[warn] arxiv fetch failed for %s: %s" % (category, e))
        return []
    entries: List[Dict[str, str]] = []
    for block in re.findall(r"<entry>(.*?)</entry>", data, re.S):
        def g(tag: str) -> str:
            m = re.search(r"<%s>(.*?)</%s>" % (tag, tag), block, re.S)
            return re.sub(r"\s+", " ", m.group(1)).strip() if m else ""
        title = g("title")
        summary = g("summary")
        published = g("published")[:10]
        if since and published < since:
            continue
        link = ""
        m = re.search(r"<id>(.*?)</id>", block, re.S)
        if m:
            link = m.group(1).strip()
        authors = ", ".join(re.findall(r"<name>(.*?)</name>", block))
        doi = g("arxiv:doi") or ""
        if title:
            entries.append({
                "title": title, "authors": authors, "date": published,
                "url": link, "abstract": summary, "doi": doi,
                "source": "ArXiv/%s" % category,
            })
    return entries


# --------------------------------------------------------------------------- #
# crawl4ai domain crawl (optional)
# --------------------------------------------------------------------------- #
def crawl4ai_domains() -> List[Dict[str, str]]:
    """Optional: use crawl4ai to pull authoritative domain pages. No-op if not installed."""
    try:
        from crawl4ai import WebCrawler  # type: ignore
    except Exception:
        print("[info] crawl4ai not installed; skipping domain crawl (graceful degradation).")
        return []
    out: List[Dict[str, str]] = []
    crawler = WebCrawler()
    crawler.warmup()
    for d in DOMAINS:
        try:
            res = crawler.run(url="https://" + d)
            out.append({
                "title": "Domain scan: " + d, "authors": "",
                "date": str(datetime.date.today()), "url": "https://" + d,
                "abstract": (getattr(res, "markdown", "") or "")[:400],
                "doi": "", "source": "Web/" + d,
            })
        except Exception as e:
            print("[warn] crawl4ai failed for %s: %s" % (d, e))
    return out


# --------------------------------------------------------------------------- #
# Scoring
# --------------------------------------------------------------------------- #
def relevance(entry: Dict[str, str]) -> float:
    """Score = recency weight (2-year decay) + keyword-match density + evidence tier."""
    text = (entry["title"] + " " + entry["abstract"]).lower()
    kw = sum(1 for k in KEYWORDS if k in text)
    try:
        d = datetime.date.fromisoformat(entry["date"])
        age_days = (datetime.date.today() - d).days
        rec = max(0.0, 1.0 - age_days / 730.0)  # 2-year decay
    except Exception:
        rec = 0.0
    tier = 0.0
    for i, t in enumerate(EVIDENCE_TIERS):
        if t in text:
            tier = max(tier, (len(EVIDENCE_TIERS) - i) / len(EVIDENCE_TIERS))
            break
    return kw + 2.0 * rec + tier


# --------------------------------------------------------------------------- #
# Append
# --------------------------------------------------------------------------- #
def append_entries(entries: Iterable[Dict[str, str]]) -> int:
    existing = _existing_hashes()
    new_rows: List[str] = []
    log_lines: List[str] = []
    for e in sorted(entries, key=relevance, reverse=True):
        key = _hash(e["url"] or e["title"])
        if key in existing:
            continue
        existing.add(key)
        row = "| {t} | {a} | {y} | {src} | {u} | score={s:.2f} <!--h:{h}--> |".format(
            t=e["title"][:90].replace("|", "/"),
            a=(e.get("authors", "")[:40] or "-"),
            y=(e["date"][:4] or "-"),
            src=e.get("source", "ArXiv/Web"),
            u=e["url"] or "-", s=relevance(e), h=key)
        new_rows.append(row)
        log_lines.append("- %s — added: %s" % (datetime.date.today().isoformat(),
                                               e["title"][:90]))
    if not new_rows:
        print("[info] no new entries to append.")
        return 0
    with open(BRAIN, "a", encoding="utf-8") as f:
        f.write("\n<!-- auto-appended %s -->\n" % datetime.date.today().isoformat())
        f.write("\n".join(new_rows) + "\n")
        f.write("\n".join(log_lines) + "\n")
    print("[ok] appended %d new entries." % len(new_rows))
    return len(new_rows)


def main(since: Optional[str] = None) -> int:
    """Run the full crawl + append pipeline. Returns count of appended entries."""
    entries: List[Dict[str, str]] = []
    for cat in ARXIV_CATEGORIES:
        entries += fetch_arxiv(cat, since=since)
    entries += crawl4ai_domains()
    if not entries:
        print("[info] nothing fetched (offline?). Brain left unchanged.")
        return 0
    return append_entries(entries)


if __name__ == "__main__":
    import sys
    since_arg = None
    for i, a in enumerate(sys.argv[1:]):
        if a == "--since" and i + 2 <= len(sys.argv) - 1:
            since_arg = sys.argv[i + 2]
    main(since=since_arg)
