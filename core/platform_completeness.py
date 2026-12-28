"""Fix36 (Blade Dec 28 2026): per-platform completeness self-check.

Blade: "fleet one should only return the ones that are missing
data or incomplete if all the work is there and everything is
answered and shown per platform rules/needs then it doesnt need
to be returned".

Fleet 2 therefore checks its own package against the platform's
needs BEFORE staging to Neon, and shows the checklist in the
payload/report: every required item present -> complete, not
returnable; anything missing is named exactly, and only that is
what Fleet 1 may return for correction. Requirements come from
the platform baseline below plus whatever the Scanner/program
data actually carries (scope, structured scope, explicit
rules/requirements fields) — program rules are never invented:
an explicit program requirement is shown as captured-or-missing,
not paraphrased into a fake rule.
"""
import re

# Baseline submission needs per platform (what a complete report
# must answer/show). Keys map to evidence checks below.
_PLATFORM_ITEMS = {
    "immunefi": (
        "program_and_scope", "in_scope_asset", "description",
        "impact", "severity_classification", "poc_reproduction",
        "affected_code", "recommendation"),
    "cantina": (
        "program_and_scope", "in_scope_asset", "description",
        "impact", "severity_classification", "poc_reproduction",
        "affected_code"),
    "sherlock": (
        "program_and_scope", "in_scope_asset", "description",
        "root_cause", "impact", "severity_classification",
        "poc_reproduction", "affected_code"),
    "code4rena": (
        "program_and_scope", "in_scope_asset", "description",
        "root_cause", "impact", "severity_classification",
        "poc_reproduction", "affected_code"),
    "disclose": (
        "program_and_scope", "in_scope_asset", "description",
        "impact", "poc_reproduction"),
    "hackerone": (
        "program_and_scope", "in_scope_asset", "description",
        "impact", "severity_classification", "poc_reproduction"),
    "bugcrowd": (
        "program_and_scope", "in_scope_asset", "description",
        "impact", "severity_classification", "poc_reproduction"),
}
_DEFAULT_ITEMS = (
    "program_and_scope", "in_scope_asset", "description",
    "impact", "poc_reproduction", "affected_code")

_LABELS = {
    "program_and_scope": "program identified with scope/policy reference",
    "in_scope_asset": "in-scope asset/contract/address identified",
    "description": "vulnerability description / hypothesis answered",
    "root_cause": "root cause shown",
    "impact": "impact answered",
    "severity_classification": "severity classification established",
    "poc_reproduction": "PoC / reproduction shown and passing",
    "affected_code": "affected file/function shown",
    "recommendation": "recommendation / fix direction shown",
    "program_requirements_captured":
        "explicit program rules/requirements from Scanner data captured",
}

_HONEST_NO_POC = ("no real poc", "no poc", "not applicable",
                  "honest artifact", "no finding")


def normalize_platform(bounty):
    raw = str((bounty or {}).get("bounty_platform")
              or (bounty or {}).get("platform")
              or (bounty or {}).get("source") or "").lower()
    bid = str((bounty or {}).get("bounty_id") or "").lower()
    for name in _PLATFORM_ITEMS:
        if name in raw or bid.startswith(name + ":") or name in bid:
            return name
    if "disclose" in raw or "disclose" in bid:
        return "disclose"
    return raw.strip() or "unknown"


def _text(*values):
    for v in values:
        if isinstance(v, str) and v.strip():
            return v.strip()
        if isinstance(v, (list, tuple)) and v:
            joined = " ".join(str(x) for x in v if str(x).strip())
            if joined.strip():
                return joined.strip()
    return ""


def _explicit_requirements(bounty):
    b = bounty or {}
    for key in ("requirements", "program_requirements", "rules",
                "program_rules", "guidelines", "submission_requirements",
                "disclosure_requirements"):
        v = b.get(key)
        if v:
            return v
    raw = b.get("raw") if isinstance(b.get("raw"), dict) else {}
    for key in ("requirements", "rules", "guidelines"):
        if raw.get(key):
            return raw[key]
    return None


def platform_completeness(bounty=None, target=None, analysis=None,
                          poc_code="", trial_results=None,
                          severity=None, formatted=""):
    """Checklist for one staged package. Returns dict with
    complete (bool), returnable (not complete), missing (exact
    item keys), items (shown work), platform, source."""
    b = bounty if isinstance(bounty, dict) else {}
    t = target if isinstance(target, dict) else {}
    a = analysis if isinstance(analysis, dict) else {}
    platform = normalize_platform(b)
    required = list(_PLATFORM_ITEMS.get(platform, _DEFAULT_ITEMS))
    explicit = _explicit_requirements(b)
    if explicit:
        required.append("program_requirements_captured")

    trials = [x for x in (trial_results or []) if isinstance(x, dict)]
    trials_passed = sum(1 for x in trials if x.get("passed") is True)
    poc = str(poc_code or a.get("simulation_poc") or "")
    poc_real = bool(poc.strip()) and not any(
        m in poc.lower()[:400] for m in _HONEST_NO_POC)
    foundry = a.get("foundry") if isinstance(a.get("foundry"), dict) else {}
    scope_text = _text(b.get("scope"), b.get("structured_scope"),
                       t.get("structured_scope"), b.get("scope_url"),
                       b.get("program_url"), b.get("platform_url"))
    asset_text = _text(t.get("target_address"), b.get("target_address"),
                       b.get("repo_url"), t.get("repo_url"),
                       b.get("asset_names"), b.get("scope"),
                       b.get("structured_scope"))
    sev = _text(severity, b.get("finding_severity"),
                a.get("finding_severity"), a.get("severity"))
    checks = {
        "program_and_scope": bool(
            (b.get("platform_url") or b.get("program_url")
             or b.get("bounty_url")) and scope_text),
        "in_scope_asset": bool(asset_text),
        "description": bool(_text(a.get("hypothesis"),
                                  a.get("description"),
                                  a.get("vulnerability_type"),
                                  b.get("vulnerability_type")
                                  if b.get("vulnerability_type")
                                  not in (None, "unknown") else "")),
        "root_cause": bool(_text(a.get("root_cause"),
                                 a.get("hypothesis"))),
        "impact": bool(_text(a.get("impact"))),
        "severity_classification": bool(
            sev and sev.upper() not in ("UNKNOWN", "NONE", "")),
        # Shown AND passing: a PoC that did not pass is missing
        # data, exactly what may be returned.
        "poc_reproduction": bool(
            poc_real and (trials_passed >= 1
                          or foundry.get("verified") is True)),
        "affected_code": bool(_text(a.get("target_file"),
                                    a.get("target_function"))),
        "recommendation": bool(_text(a.get("recommendation"),
                                     a.get("remediation"),
                                     a.get("fix"), a.get("mitigation"))),
        "program_requirements_captured": bool(explicit),
    }
    items = [{"key": key, "label": _LABELS.get(key, key),
              "required": True, "present": bool(checks.get(key))}
             for key in required]
    missing = [i["key"] for i in items if not i["present"]]
    complete = not missing
    return {
        "platform": platform,
        "complete": complete,
        # Blade Dec 28: complete per platform rules/needs does
        # not need to be returned; only missing/incomplete may be.
        "returnable": not complete,
        "missing": missing,
        "items": items,
        "source": ("platform baseline checklist + Scanner/program "
                   "data fields present on the bounty"
                   + ("; explicit program requirements captured"
                      if explicit else
                      "; no explicit program requirements in "
                      "Scanner data")),
    }
