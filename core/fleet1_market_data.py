"""Fix25 (Blade Dec 20 2026): Scanner uses Fleet 1 real-world data.

Fleet 1 (the XPS ecosystem) writes real-world market data to Neon
(bbb_market_data and friends). The Fleet 2 Scanner reads it
READ-ONLY to rank/pick real bounties: a bounty whose protocol /
symbol / chain shows up in Fleet 1's live market data is a live,
real-world target and ranks above an otherwise-equal listing with
no market signal.

Degrades gracefully: no Neon connection, no market table, or an
unexpected schema all return an empty summary with the reason
recorded — the scan proceeds on listing data alone and the payload
says exactly what data was (not) used. Nothing here writes.
"""
import re

# Candidate Fleet 1 market tables, most specific first.
MARKET_TABLE_CANDIDATES = (
    "bbb_market_data", "bbb_fleet1_market_data", "fleet1_market_data",
    "market_data", "bbb_market_prices", "market_prices",
)
_TOKEN_KEYS = ("symbol", "ticker", "asset", "protocol", "name",
               "chain", "network", "pair", "token")
_STOP = {"usd", "usdt", "usdc", "the", "and", "price", "data"}


def summarize_market_rows(rows, table="") -> dict:
    """Token/symbol summary of Fleet 1 market rows (pure, testable)."""
    tokens = {}
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        for key, value in row.items():
            if str(key).lower() not in _TOKEN_KEYS:
                continue
            for tok in re.findall(r"[a-z0-9]{2,}", str(value or "").lower()):
                if tok not in _STOP:
                    tokens[tok] = tokens.get(tok, 0) + 1
    return {
        "available": bool(rows),
        "table": table or "",
        "rows_read": len(rows or []),
        "tokens": tokens,
        "reason": ("" if rows else
                   "no Fleet 1 market rows read; ranking on listing "
                   "data alone"),
    }


def apply_market_ranking(bounties, summary) -> list:
    """Boost priority_score for bounties matching Fleet 1 market
    tokens; record on each bounty what data was used. Mutates and
    returns the list. No summary/tokens = no change, honestly noted."""
    summary = summary if isinstance(summary, dict) else {}
    tokens = summary.get("tokens") or {}
    used = {
        "available": bool(summary.get("available")),
        "table": summary.get("table") or "",
        "rows_read": summary.get("rows_read") or 0,
        "reason": summary.get("reason") or "",
    }
    for bounty in bounties or []:
        if not isinstance(bounty, dict):
            continue
        text = " ".join(str(bounty.get(k) or "") for k in (
            "bounty_title", "program_name", "platform",
            "vulnerability_type", "chain")).lower()
        text += " " + " ".join(
            str(s) for s in (bounty.get("scope") or [])
            + (bounty.get("asset_names") or [])).lower()
        hits = sorted(t for t in tokens
                      if re.search(rf"\b{re.escape(t)}\b", text))
        boost = min(25.0, 5.0 * len(hits)) if hits else 0.0
        if boost:
            bounty["priority_score"] = float(
                bounty.get("priority_score") or 0) + boost
        bounty["fleet1_market_data"] = {
            **used, "matched_tokens": hits, "ranking_boost": boost}
    return bounties


async def fetch_fleet1_market_summary(comms) -> dict:
    """Read-only Neon lookup of Fleet 1 market data via comms.

    Discovers the market table from information_schema (schema is
    Fleet 1's, not assumed), then reads a bounded slice. Any
    failure returns an unavailable summary with the reason."""
    fetch = getattr(comms, "_pg_fetch", None) if comms else None
    if fetch is None:
        return {**summarize_market_rows([]),
                "reason": "no Neon connection available to Scanner; "
                          "ranking on listing data alone"}
    try:
        tables = await fetch(
            "SELECT table_name FROM information_schema.tables "
            "WHERE table_schema = 'public' AND table_name LIKE $1",
            "%market%")
        names = [str(r["table_name"]) for r in (tables or [])
                 if isinstance(r, dict) or hasattr(r, "keys")]
        # asyncpg Records support dict(); normalize defensively.
        if not names and tables:
            names = [str(dict(r)["table_name"]) for r in tables]
        table = next((t for t in MARKET_TABLE_CANDIDATES if t in names),
                     names[0] if names else "")
        if not table:
            return {**summarize_market_rows([]),
                    "reason": "no Fleet 1 market-data table found in "
                              "Neon (looked for bbb_market_data etc.); "
                              "ranking on listing data alone"}
        if not re.fullmatch(r"[a-zA-Z0-9_]+", table):
            return {**summarize_market_rows([]),
                    "reason": f"market table name {table!r} rejected"}
        rows = await fetch(f'SELECT * FROM "{table}" LIMIT 200')
        rows = [dict(r) for r in (rows or [])]
        return summarize_market_rows(rows, table=table)
    except Exception as e:
        return {**summarize_market_rows([]),
                "reason": f"Fleet 1 market-data read failed "
                          f"({type(e).__name__}); ranking on listing "
                          "data alone"}
