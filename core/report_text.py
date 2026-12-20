"""
BBB Fleet 2 — rendered-report text hygiene + header fields (gap 4).

Two jobs, both about the text a human/platform eventually reads:

1. ``strip_internal_comments`` removes internal fix-number markers
   ("fix #11" style) and agent-template residue (``B2-*-Verifier``
   User-Agent strings) from RENDERED submission text. It is
   deliberately conservative and line-based: it only removes whole
   comment lines, trailing comments, and parenthetical fix references
   in prose. Code semantics are preserved — a ``#`` inside a string
   literal is not a comment, and non-comment code is never dropped.

2. ``program_header_fields`` is the single source for the report
   header (program URL, date, target address) so the header can never
   show "N/A" for a value the payload carries, and the header address
   is the same address the PoC targets (analysis target first, then
   the intake contract address — never a different scope address).
"""

import re
from datetime import datetime, timezone

# "fix #11", "Fix#9", "fixes #4", "fix #11 §2" (the section suffix is
# handled by the parenthetical/trailing cleanup, the core marker is
# what identifies an internal reference).
_FIX_MARKER = re.compile(r"\bfix(?:es)?\s*#\s*\d+", re.IGNORECASE)
# Internal agent-template User-Agent residue, e.g. "B2-Minter-Verifier".
_UA_RESIDUE = re.compile(r"\bB2-[A-Za-z]+-Verifier\b")
_NEUTRAL_UA = "verifier"
# Parenthetical prose reference: "(fix #11)", "(fix #11, item 13)".
_PAREN_FIX = re.compile(r"\s*\([^()]*\bfix(?:es)?\s*#\s*\d+[^()]*\)",
                        re.IGNORECASE)
# Trailing prose reference: " — fix #11", ", fix #9." at end of line.
_TRAILING_FIX = re.compile(
    r"\s*(?:—|–|-|,|:)?\s*\bfix(?:es)?\s*#\s*\d+(?:\s*§\s*\d+)?\.?\s*$",
    re.IGNORECASE)


def _comment_start(line: str):
    """Index where a ``#`` comment starts outside any string literal,
    or None. Conservative: tracks single/double quotes with backslash
    escapes on this line only; an unterminated quote means no comment
    is recognised (the line is left untouched)."""
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "#":
            return i
        i += 1
    return None


def _is_internal(text: str) -> bool:
    return bool(_FIX_MARKER.search(text) or _UA_RESIDUE.search(text))


def _fix_marker_outside_strings(line: str) -> bool:
    """True when a fix marker appears outside any string literal —
    a marker inside a quoted value is data, not internal narration,
    and the line must be preserved verbatim."""
    quote = None
    i = 0
    outside = []
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
        else:
            outside.append(ch)
        i += 1
    return bool(_FIX_MARKER.search("".join(outside)))


def strip_internal_comments(text) -> str:
    """Remove internal fix-number comments / template residue.

    - Whole comment lines (``# ...`` or ``// ...``) referencing a fix
      number or a ``B2-*-Verifier`` UA are dropped.
    - Trailing comments referencing them are cut; the code before the
      comment is kept verbatim.
    - ``B2-*-Verifier`` strings anywhere else (e.g. a User-Agent value
      in code) are replaced with a neutral token.
    - Parenthetical / trailing fix references in prose lines are
      removed; a prose line left empty (or a bare bullet) is dropped.
    Everything else — including ``#`` inside string literals and
    ordinary comments — is preserved.
    """
    if not text:
        return text or ""
    out = []
    for line in str(text).split("\n"):
        stripped = line.strip()
        # Whole-line comments.
        if stripped.startswith("#") or stripped.startswith("//"):
            if _is_internal(stripped):
                continue
            out.append(_UA_RESIDUE.sub(_NEUTRAL_UA, line))
            continue
        # Trailing #-comment (outside strings).
        idx = _comment_start(line)
        if idx is not None and idx > 0:
            comment = line[idx:]
            if _is_internal(comment):
                line = line[:idx].rstrip()
                if not line.strip():
                    continue
                out.append(_UA_RESIDUE.sub(_NEUTRAL_UA, line))
                continue
        # Trailing //-comment: only when clearly a comment (space
        # before //, fix marker after) — Python floor-division and
        # URLs in strings must survive.
        m = re.search(r"\s//\s.*$", line)
        if m and _FIX_MARKER.search(m.group(0)) and \
                _comment_start(line[:m.start()]) is None and \
                line[:m.start()].count('"') % 2 == 0 and \
                line[:m.start()].count("'") % 2 == 0:
            line = line[:m.start()].rstrip()
            if not line.strip():
                continue
            out.append(_UA_RESIDUE.sub(_NEUTRAL_UA, line))
            continue
        # Prose fix references (never markers inside string literals).
        if _fix_marker_outside_strings(line):
            cleaned = _PAREN_FIX.sub("", line)
            cleaned = _TRAILING_FIX.sub("", cleaned)
            # A line that is only a fix reference (e.g. "Fix #11: ...")
            # with no other content marker is internal narration.
            if _FIX_MARKER.search(cleaned):
                # Keep the text after the marker only if the marker is
                # a leading label and real content follows a colon.
                lead = re.match(
                    r"^\s*(?:[-*]\s*)?fix(?:es)?\s*#\s*\d+"
                    r"(?:\s*§\s*\d+)?\s*[:—-]\s*(.+)$",
                    cleaned, re.IGNORECASE)
                if lead and not _FIX_MARKER.search(lead.group(1)):
                    cleaned = lead.group(1)
                else:
                    continue
            cleaned = cleaned.rstrip()
            if cleaned.strip() in ("", "-", "*", "—"):
                continue
            line = cleaned
        out.append(_UA_RESIDUE.sub(_NEUTRAL_UA, line))
    return "\n".join(out)


def program_header_fields(bounty, target, analysis, date_iso=None) -> dict:
    """Single source for report header fields (gap 4).

    ``program_url`` from the payload's platform/bounty URL (never
    dropped to N/A when present), ``date_iso`` = the attempt start
    when the caller supplies it (else now, UTC),
    ``target_address`` = the analysis target address when set, else
    the intake contract address — the same address the PoC targets,
    so header and PoC can never disagree.
    """
    bounty = bounty or {}
    target = target or {}
    analysis = analysis or {}
    program_url = (
        bounty.get("platform_url")
        or bounty.get("bounty_url")
        or bounty.get("url")
        or target.get("program_url")
        or target.get("platform_url")
        or ""
    )
    target_address = (
        analysis.get("target_address")
        or target.get("contract_address")
        or ""
    )
    if analysis.get("target_address"):
        provenance = "analysis-chosen in-scope target"
    elif target_address:
        provenance = (target.get("target_address_provenance")
                      or "first in-scope asset (program order), "
                         "no hypothesis attached")
    elif target.get("program_id"):
        target_address = target["program_id"]
        provenance = "solana program id from program scope"
    else:
        provenance = ""
    return {
        "target_address_provenance": provenance,
        "program_url": program_url,
        "date_iso": date_iso or datetime.now(timezone.utc).isoformat(),
        "target_address": target_address,
    }


def hash_status(poc_hash=None, sandbox_build_hash=None,
                sandbox_destruction_hash=None, trials_run=0) -> dict:
    """Honest hash provenance for a non-PASS/no-trial row.

    Real hashes are reported as present; hashes that cannot exist
    (no Watchdog trials -> no sandbox hashes; non-PASS -> no Boss
    verified/proof hash, no sealed package) are stated as
    not-applicable with the reason — never rendered "MISSING",
    which reads like evidence was lost instead of never created.
    """
    def _real(value):
        return isinstance(value, str) and bool(value.strip())

    if _real(sandbox_build_hash) and _real(sandbox_destruction_hash):
        sandbox = "present: real Watchdog sandbox hashes"
    elif trials_run:
        sandbox = ("absent: trials ran but Watchdog returned no "
                   "sandbox build/destruction hash")
    else:
        sandbox = ("not_applicable: no trials ran, Watchdog never "
                   "ran, so no sandbox hash exists")
    return {
        "poc_hash": ("present: SHA-256 of the stored PoC/artifact"
                     if _real(poc_hash) else
                     "absent: no PoC/artifact text was stored"),
        "sandbox_build_hash": sandbox,
        "sandbox_destruction_hash": sandbox,
        "verified_hash": ("not_applicable: non-PASS attempt, no Boss "
                          "3-trial consensus, so no verified hash "
                          "exists"),
        "proof_hash": ("not_applicable: non-PASS attempt, no Boss "
                       "3-trial consensus, so no proof hash exists"),
        "evidence_chain_hash": ("not_applicable: non-PASS attempt, "
                                "no package was sealed by "
                                "Accountant/Boss/Watchdog"),
    }


def hash_lines(poc_hash=None, sandbox_build_hash=None,
               sandbox_destruction_hash=None, trials_run=0) -> list:
    """Markdown hash lines for a non-PASS report (see hash_status).

    The PoC/artifact hash is real and always shown when the
    artifact exists; sandbox/verified hashes show their real
    value when present and the honest not-applicable reason when
    no trials ran — never "MISSING".
    """
    status = hash_status(poc_hash, sandbox_build_hash,
                         sandbox_destruction_hash, trials_run)
    lines = [
        f"- PoC/artifact SHA-256: `{poc_hash}`"
        if poc_hash else
        f"- PoC/artifact SHA-256: {status['poc_hash']}",
    ]
    for label, value, key in (
            ("Sandbox build hash", sandbox_build_hash,
             "sandbox_build_hash"),
            ("Sandbox destruction hash", sandbox_destruction_hash,
             "sandbox_destruction_hash")):
        lines.append(f"- {label}: `{value}`" if value
                     else f"- {label}: {status[key]}")
    lines.append(f"- Verified/proof hash: {status['verified_hash']}")
    lines.append(
        f"- Agent hash-chain seal: {status['evidence_chain_hash']}")
    return lines


def chain_label(target, analysis=None) -> str:
    """Human chain label: "name (chain <id>)", "chain <id>", the name
    alone, or "unknown" when intake could not resolve the chain.
    Never defaults to a guessed chain (the Rootstock/Base bug)."""
    target = target or {}
    analysis = analysis or {}
    if str(target.get("chain_status") or "").strip().lower() == "unknown":
        return "unknown"
    chain = (target.get("chain") or analysis.get("chain") or "")
    chain = str(chain).strip()
    chain_id = target.get("chain_id")
    if chain_id in (None, "", 0):
        chain_id = analysis.get("chain_id")
    if chain and chain_id not in (None, "", 0):
        return f"{chain} (chain {chain_id})"
    if chain:
        return chain
    if chain_id not in (None, "", 0):
        return f"chain {chain_id}"
    return "unknown"


def chain_is_unknown(target) -> bool:
    """True when intake explicitly could not resolve the chain.

    Explicit ``chain_status == "unknown"`` always counts. For targets
    that carry the new intake fields (asset_class present) a missing
    chain AND chain_id also counts. Legacy targets with none of the
    new fields are not retroactively declared unknown here — the
    specialist's own honest-NA path covers them.
    """
    target = target or {}
    status = str(target.get("chain_status") or "").strip().lower()
    if status == "unknown":
        return True
    if status:
        return False
    if target.get("asset_class") and not target.get("chain") \
            and target.get("chain_id") in (None, "", 0):
        return True
    return False
