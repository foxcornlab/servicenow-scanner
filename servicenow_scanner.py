#!/usr/bin/env python3
"""Detection-only triage for ServiceNow CVE-2026-138442 (+ KB3241765 companions).

Grades an operator-supplied family/build string per CVE. Never attempts a
sandbox escape, never sends a payload. Optional --url does one plain GET /
to confirm ServiceNow markers; it never affects the grade.
"""
import argparse, json, re, sys, urllib.request, urllib.error

CVES = {
    "CVE-2026-138442": {"cvss": "9.3 (4.0 CNA) / 10.0 (3.1 NVD)", "flaw": "unsafe reflection sandbox escape, unauthenticated arbitrary code (CWE-470)", "kev": "CISA KEV 2026-12-22, due 2026-12-25, forensic triage required"},
    "CVE-2026-129922": {"cvss": "8.7", "flaw": "unauthenticated cross-site scripting", "kev": "not in KEV as of 2026-12-25"},
    "CVE-2026-133518": {"cvss": "6.9", "flaw": "missing authentication", "kev": "not in KEV as of 2026-12-25"},
}
# KB3241765 fixed lines: line -> minimum W week (None = fixed as named)
KB_FIXED = {
    "zurich":    {"12": 46, "12a": 46, "12b": 46, "12m": 46, "13": 46},
    "australia": {"5a": 46, "5b": 46, "5c": None, "6": 46, "6m": 46, "7": 46, "7m": 46, "8": 46, "9": None},
    "brazil":    {"2": 46, "2m": None, "3": None},
}
# CVE-record-only fix points (not in KB table): main CVE only
CVE_ONLY = {("yokohama", "13"), ("zurich", "10")}
KNOWN_MAX = {"zurich": 13, "australia": 9, "brazil": 3, "yokohama": 13}

def parse_build(text):
    t = text.strip().lower()
    fam = next((f for f in ("yokohama", "zurich", "australia", "brazil") if f in t), None)
    if not fam:
        return None
    m = re.search(r"patch\s*(\d+)([a-z])?\b", t)
    if not m:
        return {"family": fam, "line": None, "week": None, "hotfix": None, "raw": text}
    line = m.group(1) + (m.group(2) or "")
    w = re.search(r"\bw\s*(\d+)\b", t)
    hf = re.search(r"hot\s*fix\s*(\d+)([a-z])?", t)
    return {"family": fam, "line": line, "patch": int(m.group(1)),
            "week": int(w.group(1)) if w else None,
            "hotfix": (int(hf.group(1)), hf.group(2) or "") if hf else None,
            "raw": text}

def grade(build):
    """Return (per_cve dict, notes list)."""
    notes = []
    if not build or not build.get("line"):
        return {c: "UNKNOWN" for c in CVES}, ["no family/patch line parsed; supply e.g. 'Zurich Patch 12a W46'"]
    fam, line = build["family"], build["line"]
    # CVE-record-only fix points
    if (fam, line) in CVE_ONLY:
        need = (5, "a") if fam == "yokohama" else (4, "b")
        if build["hotfix"] is None:
            return {c: "UNKNOWN" for c in CVES}, [f"{fam.title()} Patch {line} without a Hot Fix level cannot be graded; CVE record fix is Hot Fix {need[0]}{need[1]}"]
        if build["hotfix"] >= need:
            notes.append("fixed per CVE record only; KB3241765 has no such row - confirm with ServiceNow Support")
            notes.append("companions not named for this build: UNKNOWN, never implied patched")
            return {"CVE-2026-138442": "PATCHED", "CVE-2026-129922": "UNKNOWN", "CVE-2026-133518": "UNKNOWN"}, notes
        return {c: "VULNERABLE" for c in CVES}, [f"below CVE-record fix Hot Fix {need[0]}{need[1]}"]
    fixed = KB_FIXED.get(fam, {})
    if line in fixed:
        need_w = fixed[line]
        if need_w is None:
            return {c: "PATCHED" for c in CVES}, ["KB3241765 fixed build as named"]
        if build["week"] is None:
            return {c: "UNKNOWN" for c in CVES}, [f"bare patch number: the W-week is part of the grade, fixed is W{need_w} or later"]
        if build["week"] >= need_w:
            return {c: "PATCHED" for c in CVES}, [f"KB3241765 fixed build (W{build['week']} >= W{need_w})"]
        return {c: "VULNERABLE" for c in CVES}, [f"W{build['week']} is before the W{need_w} fix on this line"]
    if build["patch"] > KNOWN_MAX[fam]:
        return {c: "UNKNOWN" for c in CVES}, ["patch line newer than any named fixed build; confirm with ServiceNow Support, do not assume"]
    # CVE-record fix points with no KB build: Australia Patch 5, Brazil Patch 1
    if (fam, line) in {("australia", "5"), ("brazil", "1")}:
        return {c: "UNKNOWN" for c in CVES}, ["CVE record names this line as a fix point but KB3241765 lists no build for it; confirm exact build with Support"]
    return {c: "VULNERABLE" for c in CVES}, ["below every KB3241765 fixed line for this family"]

def probe(url):
    req = urllib.request.Request(url.rstrip("/") + "/", headers={"User-Agent": "servicenow-scanner (detection-only)"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            body = r.read(65536).decode("utf-8", "ignore").lower()
            markers = [m for m in ("servicenow", "now/nav", "sysparm") if m in body]
            return {"url": url, "status": r.status, "servicenow_markers": markers}
    except Exception as e:
        return {"url": url, "error": str(e), "servicenow_markers": []}

def assess(build_text, hosting="unknown", instance="production", url=None):
    build = parse_build(build_text) if build_text else None
    per_cve, notes = grade(build)
    if hosting == "hosted":
        notes.append("hosted posture alone never reads PATCHED: ServiceNow updated hosted instances, but grade needs the build")
        if "VULNERABLE" in per_cve.values():
            notes.append("conflict: build grades VULNERABLE on a hosted instance ServiceNow says it updated - verify the actual build, do not clear on posture")
    elif hosting in ("self-hosted", "partner-hosted"):
        notes.append(f"{hosting}: no automatic update; a fixed build must be installed (production, sub-production and clones alike)")
    if instance != "production":
        notes.append(f"{instance} instance: clones and sub-production carry the same flaw and often the same data")
    overall = "VULNERABLE" if "VULNERABLE" in per_cve.values() else ("UNKNOWN" if "UNKNOWN" in per_cve.values() else "PATCHED")
    out = {"build": build_text, "hosting": hosting, "instance": instance,
           "per_cve": per_cve, "overall": overall, "notes": notes,
           "compromise_review": ["unexpected admin accounts", "scripts and scripted REST APIs",
                                  "business rules and scheduled jobs", "stored integration credentials", "MID Server changes"]}
    if url:
        out["probe"] = probe(url)
        out["notes"].append("URL probe is presence-only and never affects the grade")
    return out

def main(argv=None):
    p = argparse.ArgumentParser(description="Detection-only ServiceNow CVE-2026-138442 triage")
    p.add_argument("--build", help='e.g. "Zurich Patch 12a W46"')
    p.add_argument("--hosting", choices=["hosted", "self-hosted", "partner-hosted", "unknown"], default="unknown")
    p.add_argument("--instance", choices=["production", "sub-production", "clone"], default="production")
    p.add_argument("--url", help="plain GET / presence probe only")
    p.add_argument("--inventory-json", help="JSON list of {build, hosting, instance}")
    p.add_argument("--json", action="store_true")
    p.add_argument("--list", action="store_true")
    a = p.parse_args(argv)
    if a.list:
        for c, d in CVES.items():
            print(c, d["cvss"], d["flaw"], "|", d["kev"])
        for fam, lines in KB_FIXED.items():
            print(fam, {k: (f"W{v}+" if v else "as named") for k, v in lines.items()})
        return 0
    if a.inventory_json:
        rows = [assess(r.get("build", ""), r.get("hosting", "unknown"), r.get("instance", "production")) for r in json.load(open(a.inventory_json))]
    elif a.build or a.url:
        rows = [assess(a.build or "", a.hosting, a.instance, a.url)]
    else:
        p.print_usage(sys.stderr); return 3
    if a.json:
        print(json.dumps(rows, indent=2))
    else:
        for r in rows:
            print(f"{r['build'] or '(no build)'} [{r['hosting']}/{r['instance']}] overall: {r['overall']}")
            for c, g in r["per_cve"].items():
                print(f"  {c}: {g}  ({CVES[c]['cvss']}, {CVES[c]['kev']})")
            for n in r["notes"]:
                print(f"  note: {n}")
            if r.get("probe"):
                print(f"  probe: {r['probe']}")
            print("  compromise review (exploitation predates the fix): " + ", ".join(r["compromise_review"]))
    if any(r["overall"] == "VULNERABLE" for r in rows): return 1
    if any(r["overall"] == "UNKNOWN" for r in rows): return 2
    return 0

if __name__ == "__main__":
    sys.exit(main())
