"""
BBB Fleet 2 — Chain Registry (RootstockLabs gap fix, Dec 16 2026)
=================================================================
Single source of truth for chain identity: chain_id, a public RPC
endpoint, the Alchemy subdomain (where Alchemy supports the chain),
and explorer hosts.

RootstockLabs failure this fixes: target.chain was empty, so the
specialist templates defaulted to Base mainnet and the PoC probed a
Rootstock (RSK, chain 30) contract on the wrong chain. Rules here:
- Unknown chain resolves to '' and rpc_url_for_chain('') == ''.
  There is NO default chain, ever.
- rpc_url_for_chain prefers Alchemy only when a key is present AND
  Alchemy supports the chain; otherwise the chain's public RPC.
- Public RPC URLs carry no credentials, so they are safe to store
  in the Neon payload (target.rpc_url). Alchemy URLs embed the key
  and must only be built at PoC runtime, never stored.
"""

import os
from typing import Dict, Optional
from urllib.parse import urlparse

# canonical name -> {chain_id, public_rpc_url, alchemy_subdomain,
# explorer_hosts, aliases, keywords}
# keywords: unambiguous program-name words for chain_from_program_text.
CHAINS: Dict[str, dict] = {
    "ethereum": {
        "chain_id": 1,
        "public_rpc_url": "https://ethereum-rpc.publicnode.com",
        "alchemy_subdomain": "eth-mainnet",
        "explorer_hosts": ("etherscan.io",),
        "aliases": ("eth", "mainnet", "ethereum-mainnet"),
        "keywords": ("ethereum",),
    },
    "base": {
        "chain_id": 8453,
        "public_rpc_url": "https://mainnet.base.org",
        "alchemy_subdomain": "base-mainnet",
        "explorer_hosts": ("basescan.org", "base.blockscout.com"),
        "aliases": ("base-mainnet",),
        "keywords": ("base",),
    },
    "arbitrum": {
        "chain_id": 42161,
        "public_rpc_url": "https://arb1.arbitrum.io/rpc",
        "alchemy_subdomain": "arb-mainnet",
        "explorer_hosts": ("arbiscan.io", "arbitrum.blockscout.com"),
        "aliases": ("arb", "arbitrum-one", "arbitrum-mainnet"),
        "keywords": ("arbitrum",),
    },
    "optimism": {
        "chain_id": 10,
        "public_rpc_url": "https://mainnet.optimism.io",
        "alchemy_subdomain": "opt-mainnet",
        "explorer_hosts": ("optimistic.etherscan.io", "optimism.blockscout.com"),
        "aliases": ("op", "optimism-mainnet"),
        "keywords": ("optimism",),
    },
    "polygon": {
        "chain_id": 137,
        "public_rpc_url": "https://polygon-rpc.com",
        "alchemy_subdomain": "polygon-mainnet",
        "explorer_hosts": ("polygonscan.com", "polygon.blockscout.com"),
        "aliases": ("matic", "polygon-pos"),
        "keywords": ("polygon",),
    },
    "bsc": {
        "chain_id": 56,
        "public_rpc_url": "https://bsc-dataseed.binance.org",
        "alchemy_subdomain": "bnb-mainnet",
        "explorer_hosts": ("bscscan.com",),
        "aliases": ("bnb", "binance", "binance-smart-chain"),
        "keywords": ("bsc", "binance smart chain"),
    },
    "rootstock": {
        "chain_id": 30,
        "public_rpc_url": "https://public-node.rsk.co",
        "alchemy_subdomain": None,  # Alchemy does not serve RSK.
        "explorer_hosts": (
            "explorer.rootstock.io",
            "rootstock.blockscout.com",
            "explorer.rsk.co",
        ),
        "aliases": ("rsk", "rootstock-mainnet", "rsk-mainnet"),
        "keywords": ("rootstock", "rsk"),
    },
    "avalanche": {
        "chain_id": 43114,
        "public_rpc_url": "https://api.avax.network/ext/bc/C/rpc",
        "alchemy_subdomain": "avax-mainnet",
        "explorer_hosts": ("snowtrace.io", "avalanche.blockscout.com"),
        "aliases": ("avax", "avalanche-c-chain"),
        "keywords": ("avalanche",),
    },
    "gnosis": {
        "chain_id": 100,
        "public_rpc_url": "https://rpc.gnosischain.com",
        "alchemy_subdomain": None,
        "explorer_hosts": ("gnosisscan.io", "gnosis.blockscout.com"),
        "aliases": ("xdai", "gnosis-chain"),
        "keywords": ("gnosis",),
    },
    "linea": {
        "chain_id": 59144,
        "public_rpc_url": "https://rpc.linea.build",
        "alchemy_subdomain": "linea-mainnet",
        "explorer_hosts": ("lineascan.build", "linea.blockscout.com"),
        "aliases": ("linea-mainnet",),
        "keywords": ("linea",),
    },
    "scroll": {
        "chain_id": 534352,
        "public_rpc_url": "https://rpc.scroll.io",
        "alchemy_subdomain": "scroll-mainnet",
        "explorer_hosts": ("scrollscan.com", "scroll.blockscout.com"),
        "aliases": ("scroll-mainnet",),
        "keywords": ("scroll",),
    },
    "solana": {
        "chain_id": None,  # not an EVM chain id
        "public_rpc_url": "https://api.mainnet-beta.solana.com",
        "alchemy_subdomain": "solana-mainnet",
        "explorer_hosts": ("solscan.io", "explorer.solana.com"),
        "aliases": ("sol", "solana-mainnet"),
        "keywords": ("solana",),
    },
}

EVM_CHAINS = frozenset(
    name for name, info in CHAINS.items() if info["chain_id"] is not None
)

_ALIAS_TO_CANONICAL: Dict[str, str] = {}
for _name, _info in CHAINS.items():
    _ALIAS_TO_CANONICAL[_name] = _name
    for _alias in _info["aliases"]:
        _ALIAS_TO_CANONICAL[_alias] = _name

_HOST_TO_CHAIN: Dict[str, str] = {}
for _name, _info in CHAINS.items():
    for _host in _info["explorer_hosts"]:
        _HOST_TO_CHAIN[_host] = _name


def normalize_chain(name) -> str:
    """Canonical chain name for `name`/alias, or '' when unknown.

    '' is the honest answer for anything unrecognized — callers must
    treat it as chain-unknown, never substitute a default.
    """
    if not name or not isinstance(name, str):
        return ""
    return _ALIAS_TO_CANONICAL.get(name.strip().lower(), "")


def chain_id(chain) -> Optional[int]:
    """EVM chain id for a canonical/alias name, or None."""
    canonical = normalize_chain(chain)
    if not canonical:
        return None
    return CHAINS[canonical]["chain_id"]


def chain_from_url(url) -> str:
    """Chain implied by a URL's explorer host, or ''."""
    if not url or not isinstance(url, str):
        return ""
    host = (urlparse(url.strip()).hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    return _HOST_TO_CHAIN.get(host, "")


def chain_from_program_text(*texts) -> str:
    """Chain named unambiguously in program slug/title text, or ''.

    Word-boundary keyword match only ('rootstocklabs' matches
    rootstock via slug prefix handling below; 'based' never matches
    base). If keywords for two different chains appear, the text is
    ambiguous and '' is returned — a guess here is exactly the
    wrong-chain failure this module exists to prevent.
    """
    import re

    haystack = " ".join(str(t or "") for t in texts).lower()
    if not haystack.strip():
        return ""
    # Split camelCase / separators so 'RootstockLabs' and
    # 'immunefi:rootstocklabs' expose the chain word.
    spaced = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", " ".join(str(t or "") for t in texts))
    haystack = re.sub(r"[^a-z0-9]+", " ", spaced.lower())
    tokens = haystack.split()
    found = set()
    for name, info in CHAINS.items():
        for keyword in info["keywords"]:
            if " " in keyword:
                if keyword in haystack:
                    found.add(name)
                continue
            for token in tokens:
                # Exact token, or token starting with the keyword
                # when the keyword is long enough to be unambiguous
                # (rootstocklabs -> rootstock; based -/-> base).
                if token == keyword or (
                    len(keyword) >= 6 and token.startswith(keyword)
                ):
                    found.add(name)
                    break
    if len(found) == 1:
        return found.pop()
    return ""


def public_rpc_url(chain) -> str:
    """Credential-free public RPC URL for the chain, or ''."""
    canonical = normalize_chain(chain)
    if not canonical:
        return ""
    return CHAINS[canonical]["public_rpc_url"]


def alchemy_subdomain(chain) -> Optional[str]:
    canonical = normalize_chain(chain)
    if not canonical:
        return None
    return CHAINS[canonical]["alchemy_subdomain"]


def rpc_url_for_chain(chain, env=None) -> str:
    """Runtime RPC URL for the chain: Alchemy when a key is present
    AND Alchemy serves the chain, else the public endpoint.
    '' for an unknown chain — never a default-chain URL.
    The returned Alchemy URL embeds the key: runtime only, do not
    store it in payloads/logs.
    """
    canonical = normalize_chain(chain)
    if not canonical:
        return ""
    environ = os.environ if env is None else env
    subdomain = CHAINS[canonical]["alchemy_subdomain"]
    if subdomain:
        for var in ("ALCHEMY_API_KEY", "ALCHEMY_API_KEY_1",
                    "ALCHEMY_API_KEY_2", "ALCHEMY_API_KEY_3"):
            key = (environ.get(var) or "").strip()
            if key:
                return f"https://{subdomain}.g.alchemy.com/v2/{key}"
    return CHAINS[canonical]["public_rpc_url"]


def allowed_rpc_hosts() -> set:
    """Every host a PoC may legitimately reach for chain RPC:
    public endpoints + Alchemy subdomains. For the Watchdog sandbox
    network allowlist."""
    hosts = set()
    for info in CHAINS.values():
        host = urlparse(info["public_rpc_url"]).hostname
        if host:
            hosts.add(host)
        if info["alchemy_subdomain"]:
            hosts.add(f"{info['alchemy_subdomain']}.g.alchemy.com")
    return hosts
