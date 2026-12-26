"""Scanner scope + on-chain handoff (Blade Dec 20 2026, Fix28).

Implements bounties_workflow.md exactly: public bounty metadata and
public on-chain reads only. Scanner pulls FULL in-scope contract
scope (never a 5-per-program sample) from Immunefi, HackenProof,
Cantina and Sherlock, extracts address+chain without guessing, and
verifies every contract on-chain at a recorded block. The handoff
record shape is bounties_onchain_data.json (kept as test fixture).

Fail closed: unknown explorer host / testnet / unsupported network
entries are skipped, never mapped to a guessed chain. GitHub-only
scopes yield no contracts; repo -> address is never guessed.
"""
import html as _html
import json
import re
import time
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urlparse

CHAINS = {  # chain_id: (name, rpc, native)
    1: ("Ethereum Mainnet", "https://ethereum-rpc.publicnode.com", "ETH"),
    10: ("OP Mainnet", "https://optimism-rpc.publicnode.com", "ETH"),
    56: ("BNB Smart Chain", "https://bsc-rpc.publicnode.com", "BNB"),
    100: ("Gnosis Chain", "https://gnosis-rpc.publicnode.com", "XDAI"),
    137: ("Polygon PoS", "https://polygon-bor-rpc.publicnode.com", "POL"),
    8453: ("Base", "https://base-rpc.publicnode.com", "ETH"),
    42161: ("Arbitrum One", "https://arbitrum-one-rpc.publicnode.com", "ETH"),
    43114: ("Avalanche C-Chain",
            "https://avalanche-c-chain-rpc.publicnode.com", "AVAX"),
}
HOST_CHAIN = {
    "etherscan.io": 1, "optimistic.etherscan.io": 10,
    "explorer.optimism.io": 10, "bscscan.com": 56,
    "gnosisscan.io": 100, "polygonscan.com": 137,
    "basescan.org": 8453, "arbiscan.io": 42161,
    "snowtrace.io": 43114, "snowscan.xyz": 43114,
}
SHERLOCK_NETWORK = {"ETHEREUM": 1, "OPTIMISM": 10, "BNB": 56,
                    "GNOSIS": 100, "POLYGON": 137, "BASE": 8453,
                    "ARBITRUM": 42161, "AVALANCHE": 43114}
EIP1967_IMPL_SLOT = ("0x360894a13ba1a3210667c828492db98dca3e2076cc3735"
                     "a920a3ca505d382bbc")
# Trailing boundary is alphanumeric, not just hex: 0x<40hex>g is a
# longer token, not an address followed by punctuation.
ADDR_RE = re.compile(r"(?<![0-9a-zA-Z])0x[0-9a-fA-F]{40}(?![0-9a-zA-Z])")
ADDR_FULL_RE = re.compile(r"0x[0-9a-fA-F]{40}")
USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/126.0 Safari/537.36")


def _now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


# --- Keccak-256 (pure python; hashlib.sha3_256 is NIST, not Keccak) ---
_RC = [0x1, 0x8082, 0x800000000000808a, 0x8000000080008000, 0x808b,
       0x80000001, 0x8000000080008081, 0x8000000000008009, 0x8a, 0x88,
       0x80008009, 0x8000000a, 0x8000808b, 0x800000000000008b,
       0x8000000000008089, 0x8000000000008003, 0x8000000000008002,
       0x8000000000000080, 0x800a, 0x800000008000000a, 0x8000000080008081,
       0x8000000000008080, 0x80000001, 0x8000000080008008]
_R = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
      [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _M if n else x


def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0)
    padded.append(0x80)
    s = [[0] * 5 for _ in range(5)]
    for off in range(0, len(padded), rate):
        blk = padded[off:off + rate]
        for i in range(rate // 8):
            s[i % 5][i // 5] ^= int.from_bytes(blk[i * 8:i * 8 + 8], "little")
        for rc in _RC:
            c = [s[x][0] ^ s[x][1] ^ s[x][2] ^ s[x][3] ^ s[x][4]
                 for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5):
                    s[x][y] ^= d[x]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = _rol(s[x][y], _R[x][y])
            for x in range(5):
                for y in range(5):
                    s[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) & _M
            s[0][0] ^= rc
    out = b""
    while len(out) < 32:
        for y in range(5):
            for x in range(5):
                out += s[x][y].to_bytes(8, "little")
        if len(out) >= 32:
            break
    return out[:32]


def checksum_address(address: str) -> str:
    hexpart = address.lower().replace("0x", "")
    h = keccak256(hexpart.encode()).hex()
    return "0x" + "".join(
        ch.upper() if ch in "abcdef" and int(h[i], 16) >= 8 else ch
        for i, ch in enumerate(hexpart))


def chain_from_url(url):
    """Exact host mapping only; testnets/unknown -> None (skip)."""
    try:
        host = (urlparse(str(url or "")).hostname or "").lower()
    except Exception:
        return None
    return HOST_CHAIN.get(host)


def extract_contracts(entries):
    """entries: dicts name/url/text/chain_id/scope_added_at.
    Returns deduped (chain_id,address) contract dicts, full scope."""
    out, seen = [], set()
    for e in entries or []:
        text = str(e.get("url") or e.get("text") or "")
        m = ADDR_RE.search(text)
        if not m:
            continue
        url_m = re.search(r"https?://[^\s|)\]]+", text)
        chain_id = e.get("chain_id") or chain_from_url(
            url_m.group(0) if url_m else text)
        if chain_id not in CHAINS:
            continue
        listed = m.group(0)
        key = (chain_id, listed.lower())
        if key in seen:
            continue
        seen.add(key)
        addr = checksum_address(listed)
        host = next((h for h, c in HOST_CHAIN.items() if c == chain_id), "")
        # Explorer host trust: a listed URL is only kept as the
        # explorer/scope URL when its host is a known explorer for
        # THIS chain. An untrusted/mismatched host (phishing lookalike
        # or wrong-chain explorer) is replaced by the canonical
        # explorer URL and never stored as a trusted link.
        url_host = (urlparse(url_m.group(0)).hostname or "").lower() \
            if url_m else ""
        trusted = HOST_CHAIN.get(url_host) == chain_id
        canonical = f"https://{host}/address/{addr}"
        out.append({
            "name": (str(e.get("name") or "").strip() or None),
            "chain": CHAINS[chain_id][0], "chain_id": chain_id,
            "address": addr, "address_as_listed": listed,
            "checksum_mismatch": bool(
                listed != listed.lower() and listed != listed.upper()
                and listed != addr),
            "explorer_url": (url_m.group(0) if trusted else canonical),
            "explorer_host_trusted": trusted,
            "scope_source_url": (url_m.group(0) if trusted else None),
            "scope_added_at": e.get("scope_added_at"),
            "listed_in_official_scope": True,
            "onchain_verification": None,
        })
    return out


def structured_scope(contracts):
    """Contracts -> [{name,address,chain_id,explorer_url}] (+
    onchain_verification when present), deduped by (chain,address).
    This is the address-only intake shape: no repo required."""
    out, seen = [], set()
    for c in contracts or []:
        if not isinstance(c, dict):
            continue
        addr = str(c.get("address") or "")
        cid = c.get("chain_id")
        if not ADDR_FULL_RE.fullmatch(addr) or cid not in CHAINS:
            continue
        key = (cid, addr.lower())
        if key in seen:
            continue
        seen.add(key)
        addr = checksum_address(addr)
        host = next((h for h, ch in HOST_CHAIN.items() if ch == cid), "")
        url = str(c.get("explorer_url") or "")
        if HOST_CHAIN.get((urlparse(url).hostname or "").lower()) != cid:
            url = f"https://{host}/address/{addr}"
        entry = {"name": c.get("name"), "address": addr,
                 "chain_id": cid, "explorer_url": url}
        if c.get("onchain_verification"):
            entry["onchain_verification"] = c["onchain_verification"]
        if c.get("source_verification"):
            entry["source_verification"] = c["source_verification"]
        out.append(entry)
    return out


def normalize_structured_scope(entries):
    """Validate an incoming structured scope (scanner/bounty dict)
    into the canonical shape; invalid/untrusted entries dropped or
    canonicalized, never guessed. Accepts scope_onchain contract
    dicts too (same fields)."""
    return structured_scope(entries)


def verified_structured_scope(entries):
    """Structured entries whose on-chain verification proved
    bytecode at a pinned block."""
    return [e for e in structured_scope(entries)
            if (e.get("onchain_verification") or {}).get("has_bytecode")
            is True]


# --- fetching (injectable for tests) ---
def http_get(url, timeout=25):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def http_post_json(url, payload, timeout=30):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"User-Agent": USER_AGENT,
                 "content-type": "application/json",
                 "Accept-Encoding": "identity", "Connection": "close"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


# --- Immunefi ---
def parse_immunefi_listing(page_html):
    """Flight payload: unescape \\" then raw_decode each bounty object."""
    text = page_html.replace('\\"', '"')
    dec = json.JSONDecoder()
    out, seen = [], set()
    for m in re.finditer(r'\{"contentfulId"', text):
        try:
            obj, _ = dec.raw_decode(text[m.start():])
        except Exception:
            continue
        slug = obj.get("slug")
        if slug and slug not in seen and "maxBounty" in obj:
            seen.add(slug)
            out.append(obj)
    return out


def immunefi_active(item, now=None):
    if item.get("pausedAt") or item.get("inviteOnly"):
        return False
    end = item.get("endDate")
    if end:
        try:
            dt = datetime.fromisoformat(str(end).replace("Z", "+00:00"))
            if dt < (now or datetime.now(timezone.utc)):
                return False
        except Exception:
            pass
    return True


def parse_immunefi_scope(page_html):
    text = page_html.replace('\\"', '"')
    idx = text.find('{"bounty":{')
    if idx < 0:
        return None
    try:
        obj, _ = json.JSONDecoder().raw_decode(text[idx:])
        return obj.get("bounty")
    except Exception:
        return None


def immunefi_contracts(bounty):
    entries, hosts, sc = [], Counter(), 0
    for a in (bounty or {}).get("assets") or []:
        url = a.get("url") or ""
        host = (urlparse(url).hostname or "").lower()
        if host:
            hosts[host] += 1
        if a.get("type") == "smart_contract":
            sc += 1
            entries.append({"name": a.get("description"), "url": url,
                            "scope_added_at": a.get("addedAt")})
    return extract_contracts(entries), hosts, sc


def immunefi_rewards(bounty):
    out = []
    for r in (bounty or {}).get("programRewards") or []:
        sev = str(r.get("severity") or "").lower()
        kind = str(r.get("assetType") or "").replace("_", " ")
        model = r.get("rewardModel")
        if model == "fixed" and r.get("fixedReward"):
            amt = f"${r['fixedReward']:,} (fixed)"
        elif model == "range" and r.get("minReward") and r.get("maxReward"):
            amt = f"${r['minReward']:,} - ${r['maxReward']:,}"
        elif r.get("maxReward"):
            amt = f"up to ${r['maxReward']:,}"
        else:
            continue
        out.append(f"{kind} {sev}: {amt}".strip())
    return out


# --- HackenProof ---
def unflatten_nuxt(data):
    memo = {}

    def resolve(i, depth=0):
        if depth > 60:
            return i
        if isinstance(i, dict):
            return {k: resolve(x, depth + 1) for k, x in i.items()}
        if isinstance(i, list):
            if i and i[0] in ("Reactive", "Ref", "ShallowReactive", "ShallowRef") and len(i) > 1:
                return resolve(i[1], depth + 1)
            return [resolve(x, depth + 1) for x in i]
        if not isinstance(i, int) or isinstance(i, bool) \
                or i < 0 or i >= len(data):
            return i
        if i in memo:
            return memo[i]
        v = data[i]
        memo[i] = None  # cycle guard
        if isinstance(v, dict):
            out = {k: resolve(x, depth + 1) for k, x in v.items()}
        elif isinstance(v, list):
            if v and v[0] in ("Reactive", "Ref", "ShallowReactive", "ShallowRef") and len(v) > 1:
                out = resolve(v[1], depth + 1)
            else:
                out = [resolve(x, depth + 1) for x in v]
        else:
            out = v
        memo[i] = out
        return out
    return [resolve(i) for i in range(len(data))]


def parse_hackenproof_program(page_html):
    m = re.search(r'<script[^>]*id="__NUXT_DATA__"[^>]*>(.*?)</script>',
                  page_html, re.S)
    if not m:
        return None
    try:
        flat = json.loads(m.group(1))
    except Exception:
        return None
    for obj in unflatten_nuxt(flat):
        if isinstance(obj, dict) and "scopes" in obj and "title" in obj \
                and "state" in obj:
            return obj
    return None


def hackenproof_active(prog):
    return prog.get("state") == "published" and \
        ((prog.get("activityStatus") or {}).get("name") == "Active")


def hackenproof_contracts(prog):
    entries, hosts, sc = [], Counter(), 0
    for s in prog.get("scopes") or []:
        if s.get("out_of_scope"):
            continue
        target = str(s.get("target") or "")
        host = (urlparse(target).hostname or "").lower()
        if host:
            hosts[host] += 1
        if str(s.get("title") or "").lower() == "smart contract":
            sc += 1
            label = str(s.get("target_description") or "").splitlines()
            entries.append({
                "name": (label[0].replace("`", "").strip() if label else None),
                "url": target, "text": target})
    return extract_contracts(entries), hosts, sc


def hackenproof_slugs(sitemap_xml):
    return sorted({m.group(1) for m in re.finditer(
        r"<loc>[^<]*/programs/([^</]+)</loc>", sitemap_xml)})


# --- Cantina ---
def cantina_active(item):
    return item.get("status") == "live" and \
        item.get("kind") == "public_bounty"


def _cantina_entries(item):
    entries = []

    def walk_group(g):
        if g.get("outOfScope"):
            return
        for a in g.get("assets") or []:
            entries.append({"name": a.get("name"),
                            "url": a.get("reference") or "",
                            "text": a.get("reference") or ""})
        desc = str(g.get("description") or "")
        for row in re.findall(r"<tr[^>]*>(.*?)</tr>", desc, re.S | re.I):
            link = re.search(r'href="(https?://[^"]+)"', row)
            if not link or not ADDR_RE.search(link.group(1)):
                continue
            cells = re.findall(r"<td[^>]*>(.*?)</td>", row, re.S | re.I)
            name = re.sub(r"<[^>]+>", "", cells[0]).strip() if cells else None
            entries.append({"name": _html.unescape(name or "") or None,
                            "url": link.group(1)})
        for sub in g.get("subGroups") or []:
            walk_group(sub)
    for g in item.get("assetGroups") or []:
        walk_group(g)
    # Markdown tables/links in instructions.
    for line in str(item.get("instructions") or "").splitlines():
        if not ADDR_RE.search(line):
            continue
        link = re.search(r"\((https?://[^)]+)\)", line)
        cells = [c.strip(" `*") for c in line.strip().strip("|").split("|")]
        entries.append({"name": cells[0] if cells else None,
                        "url": link.group(1) if link else line,
                        "text": line})
    return entries


def cantina_contracts(item):
    entries = _cantina_entries(item)
    hosts = Counter((urlparse(e["url"]).hostname or "").lower()
                    for e in entries if e.get("url", "").startswith("http"))
    return extract_contracts(entries), hosts, len(entries)


# --- Sherlock ---
def sherlock_active(item):
    return bool(item.get("ready", True)) and not item.get("invite_only")


def sherlock_contracts(detail):
    scope = (detail or {}).get("scope") or {}
    entries, hosts = [], Counter()
    for c in scope.get("contracts") or []:
        cid = SHERLOCK_NETWORK.get(str(c.get("network") or "").upper())
        if cid:
            entries.append({"name": c.get("display_name"),
                            "text": c.get("address") or "", "chain_id": cid})
    for u in scope.get("urls") or []:
        url = u.get("url") or ""
        host = (urlparse(url).hostname or "").lower()
        if host:
            hosts[host] += 1
        entries.append({"name": u.get("name"), "url": url})
    return extract_contracts(entries), hosts, len(entries)


# --- On-chain verification (batched JSON-RPC) ---
def _rpc_batch(url, calls, post=http_post_json, retries=3):
    """calls: [(method, params)] -> list of results (None on error)."""
    payload = [{"jsonrpc": "2.0", "id": i, "method": m, "params": p}
               for i, (m, p) in enumerate(calls)]
    last = None
    for attempt in range(retries):
        try:
            resp = post(url, payload)
            if isinstance(resp, dict):
                resp = [resp]
            by_id = {r.get("id"): r for r in resp if isinstance(r, dict)}
            return [(by_id.get(i) or {}).get("result")
                    for i in range(len(calls))]
        except Exception as e:  # transient RPC error: backoff, then fail
            last = e
            time.sleep(0.5 * (attempt + 1))
    raise last


def verify_contracts(contracts, post=http_post_json):
    """Verify ALL contracts, grouped by chain, one pinned block per
    chain: eth_chainId must match, then eth_getCode (bytecode size),
    eth_getBalance and EIP-1967 implementation slot at that block.
    Input is deduped by (chain_id,address); addresses are EIP-55
    checksummed. RPC nulls are recorded as unknown (None), never as
    0/no-code/not-a-proxy. Returns the deduped contract list."""
    deduped, seen = [], set()
    for c in contracts or []:
        cid = c.get("chain_id")
        if cid not in CHAINS:
            raise ValueError(f"unsupported chain_id for on-chain "
                             f"verification: {cid!r}")
        addr = str(c.get("address") or "")
        if not ADDR_FULL_RE.fullmatch(addr):
            raise ValueError(f"invalid contract address: {addr!r}")
        key = (cid, addr.lower())
        if key in seen:
            continue
        seen.add(key)
        c["address"] = checksum_address(addr)
        deduped.append(c)
    by_chain = {}
    for c in deduped:
        by_chain.setdefault(c["chain_id"], []).append(c)
    for chain_id, group in by_chain.items():
        name, rpc, native = CHAINS[chain_id]
        cid_hex, block_hex = _rpc_batch(
            rpc, [("eth_chainId", []), ("eth_blockNumber", [])], post)
        if cid_hex is None or int(cid_hex, 16) != chain_id:
            raise ValueError(f"RPC chain mismatch for {chain_id}: {cid_hex}")
        if not block_hex:
            raise ValueError(f"RPC returned no block number for {chain_id}")
        block = int(block_hex, 16)
        (blk,) = _rpc_batch(
            rpc, [("eth_getBlockByNumber", [block_hex, False])], post)
        ts = None
        if isinstance(blk, dict) and blk.get("timestamp"):
            ts = datetime.fromtimestamp(
                int(blk["timestamp"], 16), tz=timezone.utc) \
                .isoformat().replace("+00:00", "Z")
        calls = []
        for c in group:
            calls += [("eth_getCode", [c["address"], block_hex]),
                      ("eth_getBalance", [c["address"], block_hex]),
                      ("eth_getStorageAt",
                       [c["address"], EIP1967_IMPL_SLOT, block_hex])]
        results = []
        for i in range(0, len(calls), 30):
            results += _rpc_batch(rpc, calls[i:i + 30], post)

        def _size(code):
            if not isinstance(code, str) or not code.startswith("0x"):
                return None
            hexpart = code[2:]
            return len(hexpart) // 2 if len(hexpart) % 2 == 0 else None

        impls = []
        for i, c in enumerate(group):
            code, bal, slot = results[i * 3:i * 3 + 3]
            size = _size(code)
            slot_ok = isinstance(slot, str) and slot.startswith("0x") \
                and len(slot) == 66
            is_proxy = (int(slot, 16) != 0) if slot_ok else None
            impl_addr = checksum_address("0x" + slot[-40:]) \
                if is_proxy else None
            if impl_addr:
                impls.append(impl_addr)
            wei = int(bal, 16) if isinstance(bal, str) and bal else None
            c["onchain_verification"] = {
                "rpc_endpoint": rpc, "chain_id": chain_id,
                "block_number": block,
                "block_timestamp_utc": ts, "verified_at_utc": _now(),
                "has_bytecode": (size > 0) if size is not None else None,
                "bytecode_size_bytes": size,
                "native_balance_wei": str(wei) if wei is not None else None,
                "native_balance": wei / 1e18 if wei is not None else None,
                "native_symbol": native,
                "eip1967_implementation_slot_raw": slot if slot_ok else None,
                "is_eip1967_proxy": is_proxy,
                "eip1967_implementation": (
                    {"address": impl_addr, "bytecode_size_bytes": None,
                     "has_code": None} if impl_addr else None),
            }
        if impls:
            codes = []
            uniq = sorted(set(impls))
            for i in range(0, len(uniq), 30):
                codes += _rpc_batch(
                    rpc, [("eth_getCode", [a, block_hex])
                          for a in uniq[i:i + 30]], post)
            sizes = {a: _size(code) for a, code in zip(uniq, codes)}
            for c in group:
                impl = c["onchain_verification"]["eip1967_implementation"]
                if impl:
                    impl["bytecode_size_bytes"] = sizes[impl["address"]]
                    sz = sizes[impl["address"]]
                    impl["has_code"] = (sz > 0) if sz is not None else None
    return deduped

def tvl(slug, get=http_get):
    if not slug:
        return None
    try:
        val = float(get(f"https://api.llama.fi/tvl/{slug}").strip())
    except Exception:
        return {"source": "https://api.llama.fi/tvl/<slug>",
                "fetched_at_utc": _now(), "by_slug": {slug: None},
                "sum_of_listed_slugs_usd": None,
                "note": "DeFiLlama slug not found / non-numeric."}
    return {"source": "https://api.llama.fi/tvl/<slug>",
            "fetched_at_utc": _now(), "by_slug": {slug: val},
            "sum_of_listed_slugs_usd": round(val),
            "note": "Sum of the listed DeFiLlama protocol slugs; "
                    "DeFiLlama methodology, approximate."}


def program_record(platform, name, slug, program_url, scope_url,
                   contracts, hosts, assets_count, sc_count, **kw):
    """Workflow schema. contracts = FULL scope, verified by caller."""
    summary = (f"{assets_count} assets in scope ({sc_count} smart "
               f"contracts). Scope links by host: " +
               ", ".join(f"{h}: {n}" for h, n in hosts.most_common()))
    rec = {
        "program_name": name, "platform": platform,
        "program_slug": slug, "program_url": program_url,
        "scope_url": scope_url, "status": kw.get("status", "active"),
        "paused_at": kw.get("paused_at"),
        "invite_only": bool(kw.get("invite_only")),
        "max_bounty_usd": kw.get("max_bounty_usd"),
        "reward_ranges": kw.get("reward_ranges") or [],
        "rewards_token": kw.get("rewards_token"),
        "kyc_required": kw.get("kyc_required"),
        "kyc_level": kw.get("kyc_level"),
        "poc_required": kw.get("poc_required"),
        "primacy": kw.get("primacy"),
        "launched_at": kw.get("launched_at"),
        "updated_at": kw.get("updated_at"),
        "assets_in_scope_count": assets_count,
        "smart_contract_assets_in_scope_count": sc_count,
        "assets_in_scope_summary": summary,
        "scope_link_hosts": dict(hosts),
        "defillama_tvl_usd": kw.get("defillama_tvl_usd"),
        "contracts": contracts,
        "structured_scope": structured_scope(contracts),
        "chains_verified": sorted({c["chain_id"] for c in contracts}),
        "generated_at_utc": _now(),
        # Workflow filter: >=2 supported in-scope addresses.
        "meets_workflow_filter": len(contracts) >= 2,
        "repo_candidates": kw.get("repo_candidates") or [],
    }
    for extra in ("max_bounty_display", "date_note",
                  "submission_fee_usd", "cantina_status_raw"):
        if kw.get(extra) is not None:
            rec[extra] = kw[extra]
    return rec


def fetch_program_scope(platform_key, slug, get=http_get,
                        post=http_post_json, verify=True, meta=None):
    """Full scope record for one program, or None on any failure."""
    meta = meta or {}
    try:
        if platform_key == "immunefi":
            bounty = parse_immunefi_scope(get(
                f"https://immunefi.com/bug-bounty/{slug}/scope/"))
            if not bounty:
                return None
            contracts, hosts, sc = immunefi_contracts(bounty)
            rec = program_record(
                "Immunefi", meta.get("program_name") or slug, slug,
                f"https://immunefi.com/bug-bounty/{slug}/information/",
                f"https://immunefi.com/bug-bounty/{slug}/scope/",
                contracts, hosts, len(bounty.get("assets") or []), sc,
                paused_at=bounty.get("pausedAt"),
                max_bounty_usd=meta.get("max_bounty_usd"),
                reward_ranges=immunefi_rewards(bounty),
                kyc_required=bounty.get("kyc"),
                kyc_level=bounty.get("kycLevel"),
                primacy=bounty.get("primacy"),
                poc_required=meta.get("poc_required"),
                launched_at=meta.get("launched_at"),
                updated_at=meta.get("updated_at"),
                defillama_tvl_usd=tvl(slug, get),
                repo_candidates=[a.get("url") for a in bounty.get("assets") or []
                                 if "github.com" in str(a.get("url") or "")])
        elif platform_key == "hackenproof":
            prog = parse_hackenproof_program(
                get(f"https://hackenproof.com/programs/{slug}"))
            if not prog or not hackenproof_active(prog):
                return None
            contracts, hosts, sc = hackenproof_contracts(prog)
            rec = program_record(
                "HackenProof", prog.get("title") or slug, slug,
                f"https://hackenproof.com/programs/{slug}",
                f"https://hackenproof.com/programs/{slug}",
                contracts, hosts,
                len([s for s in prog.get("scopes") or []
                     if not s.get("out_of_scope")]), sc,
                max_bounty_usd=prog.get("maxReward") or prog.get("maxBounty"),
                kyc_required=prog.get("kycRequired"),
                poc_required=prog.get("pocRequired"),
                submission_fee_usd=prog.get("submissionFee"),
                launched_at=prog.get("startDate"),
                updated_at=prog.get("updatedAt"),
                defillama_tvl_usd=tvl(slug, get),
                repo_candidates=[str(x.get("target")) for x in prog.get("scopes") or []
                                 if "github.com" in str(x.get("target") or "")])
        elif platform_key == "cantina":
            item = meta.get("cantina_item")
            if not item:
                items = json.loads(get("https://cantina.xyz/api/v0/bounties"))
                item = next((i for i in items
                             if str(i.get("id")) == str(slug)), None)
            if not item or not cantina_active(item):
                return None
            contracts, hosts, sc = cantina_contracts(item)
            rec = program_record(
                "Cantina", item.get("name") or slug, str(slug),
                item.get("url") or f"https://cantina.xyz/bounties/{slug}",
                item.get("url") or f"https://cantina.xyz/bounties/{slug}",
                contracts, hosts, sc, sc,
                max_bounty_usd=item.get("totalRewardPot"),
                kyc_required=item.get("kycRequired"),
                submission_fee_usd=item.get("submissionFee"),
                cantina_status_raw=item.get("status"),
                launched_at=item.get("createdAt"), updated_at=None,
                defillama_tvl_usd=tvl(meta.get("tvl_slug"), get),
                repo_candidates=re.findall(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", json.dumps(item)))
        elif platform_key == "sherlock":
            detail = json.loads(get(
                "https://api-audit-engine.sherlock.xyz/v1/bug-bounty/"
                f"programs/{slug}"))
            if not sherlock_active(detail):
                return None
            contracts, hosts, sc = sherlock_contracts(detail)
            cents = detail.get("max_payout_cents")
            rec = program_record(
                "Sherlock", detail.get("title") or detail.get("name")
                or meta.get("program_name") or slug, str(slug),
                f"https://app.sherlock.xyz/bug-bounties/{slug}",
                f"https://app.sherlock.xyz/bug-bounties/{slug}",
                contracts, hosts, sc, sc,
                invite_only=detail.get("invite_only"),
                max_bounty_usd=(cents / 100 if cents else None),
                launched_at=detail.get("live_since"),
                updated_at=detail.get("last_updated"),
                defillama_tvl_usd=tvl(meta.get("tvl_slug"), get),
                repo_candidates=(
                    [r if isinstance(r, str) else r.get("url")
                     for r in (detail.get("scope") or {}).get("repos") or []]
                    + [f"https://github.com/{c['audited_repo_name']}"
                       for c in (detail.get("scope") or {}).get("contracts") or []
                       if "/" in str(c.get("audited_repo_name") or "")]))
        else:
            return None
    except Exception:
        return None
    if verify and rec["contracts"]:
        try:
            rec["contracts"] = verify_contracts(rec["contracts"], post)
        except Exception as e:
            rec["onchain_verification_error"] = f"{type(e).__name__}: {e}"
    rec["structured_scope"] = structured_scope(rec["contracts"])
    return rec
