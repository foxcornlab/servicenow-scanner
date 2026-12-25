# `servicenow-scanner`

Detection-only per-`CVE` triage for `CVE-2026-138442`, the unauthenticated sandbox escape in the `ServiceNow AI Platform` (`CWE-470` unsafe reflection, `CVSS 4.0 9.3` / `3.1 10.0`). `ServiceNow` detected limited exploitation before remediation and notified affected customers; `CISA` added it to `KEV` on `22 Dec 2026` with a `25 Dec` federal due date and forensic triage required. Hosted instances were updated by `ServiceNow`. Self-hosted and partner-hosted instances stay exposed until a fixed build is installed, and there is no workaround. Nothing here attempts a sandbox escape or sends a payload: grading is an operator-supplied family/build string plus hosting posture, and the optional `URL` probe is one plain `GET /`.

## `What it checks`

| `CVE` | `Flaw` | `CVSS` | `Status` |
| --- | --- | --- | --- |
| `CVE-2026-138442` | Unsafe reflection sandbox escape, unauthenticated arbitrary code (`CWE-470`) | `9.3` (`4.0`, CNA) / `10.0` (`3.1`, NVD) | Exploited before the fix; `CISA KEV 2026-12-22`, due `2026-12-25`, forensic triage required, ransomware use unknown |
| `CVE-2026-129922` | Unauthenticated cross-site scripting | `8.7` | Same `KB3241765` builds; not in `KEV` as of `2026-12-25` |
| `CVE-2026-133518` | Missing authentication | `6.9` | Same `KB3241765` builds; not in `KEV` as of `2026-12-25` |

Fixed builds (`KB3241765`, December `2026` advisory): `Zurich Patch 12 / 12a / 12b / 12m / 13` at `W46` or later (`12a W48` in the November Patching Program), `Australia Patch 5a / 5b / 6 / 6m / 7 / 7m / 8` at `W46` or later plus `5c` and `9` (`5b W48` in the November Patching Program), `Brazil Patch 2` at `W46` or later plus `2m` and `3`. Affected families: `Yokohama`, `Zurich`, `Australia`, `Brazil`. No public `PoC` and no `nuclei` template were found as of `2026-12-25` checks (code search `0`).

## `Usage`

```bash
python3 servicenow_scanner.py --build "Zurich Patch 12a W48" --hosting self-hosted
python3 servicenow_scanner.py --build "Australia Patch 8"          # UNKNOWN: no W-week
python3 servicenow_scanner.py --build "Yokohama Patch 13 Hot Fix 5a"  # main PATCHED, companions UNKNOWN
python3 servicenow_scanner.py --build "Brazil Patch 2 W40" --hosting partner-hosted --instance clone
python3 servicenow_scanner.py --url https://instance.example.com --build "Zurich Patch 12 W46"  # presence probe only
python3 servicenow_scanner.py --inventory-json fleet.example.json --json
python3 servicenow_scanner.py --list
```

Exit codes: `0` patched, `1` vulnerable, `2` unknown, `3` usage error.

## `Traps`

* The `W`-week trap. `Zurich Patch 12` with no week grades `UNKNOWN`, never `PATCHED`: the week is part of the grade. `W45` on a fixed line is `VULNERABLE`.
* The hosted trap. `ServiceNow` updated the instances it hosts, so hosted posture alone never reads `PATCHED` here without a build. A vulnerable build string on a hosted instance is a conflict to verify, not a grade to clear.
* The `CVE`-record trap. The `CVE` record names `Yokohama Patch 13 Hot Fix 5a` and `Zurich Patch 10 Hot Fix 4b` as fixed points; the `KB3241765` table has no `Yokohama` row. Those grade `PATCHED` for `CVE-2026-138442` only, with confirm-with-Support flagged, and the two companions grade `UNKNOWN` there rather than implied patched. `Australia Patch 5` and `Brazil Patch 1`, also named as fix points in the record with no `KB` build, grade `UNKNOWN`.
* The missed-lines trap. `Zurich 12b`, `Australia 7m` and `Brazil 3` are fixed lines some early tables omitted; they grade fixed here.
* The clone trap. Sub-production and clones carry the same flaw and often the same data. Grade every instance, not just production.
* The patched-is-not-clean trap. Exploitation predates the fix and `KEV` requires forensic triage: review unexpected admin accounts, scripts, scripted `REST APIs`, business rules, scheduled jobs, stored integration credentials and `MID Server` changes even on a `PATCHED` grade.

## `Tests`

```bash
python3 -m unittest discover -s tests -v
```

`10` tests: every `KB` fixed line, the `W`-week trap, below-fixed lines, `CVE`-record-only builds (per-`CVE` split), ambiguous lines, hosting never clearing a grade, parsing, `CLI` exit codes, inventory, and a mock-server presence probe that never affects the grade.

## `Sources`

* `ServiceNow`, `KB3241765` December `2026` CVE advisory (support portal; fixed builds as quoted by the reports below) and the `CVE-2026-138442` record (`17 Dec 2026`, limited exploitation before remediation, `CVSS 4.0 9.3`)
* `CISA KEV` catalog (`22 Dec 2026` addition, due `25 Dec 2026`, forensic triage, ransomware unknown)
* `Patronum`, `Beazley Security`, `Search and Shield`, `errorbudget.io` (`22-23 Dec 2026`, corroborating fix tables, exploitation wording, no public `PoC`)

Where sources disagree, this scanner says so rather than picking silently: the exploitation wording (`KB3241765` text quoted by some sources says no evidence of malicious exploitation; the `CVE` record and `KEV` say limited exploitation occurred, and `KEV` is the planning fact), the score (`9.3` CNA `4.0` vs `10.0` NVD `3.1`, both printed), and the `Yokohama` / `Zurich Patch 10` fix points present in the `CVE` record but absent from the `KB` table.

## `Related work`

No `nuclei` template and no public version-grading scanner was found for `CVE-2026-138442` as of `2026-12-25`; public coverage is vendor guidance and `KEV` reporting. This scanner is the standalone counterpart: per-`CVE` build grading across all four families, posture inputs that never read as patched, and the compromise-review checklist, without sending a payload.

## `Thanks to`

* `ServiceNow` — for notifying affected customers directly and updating hosted instances
* `CISA` — for the `KEV` listing and forensic-triage flag

Educational and defensive use only. This tool detects exposure, it does not exploit anything. If you run `ServiceNow` self-hosted or through a partner, install a `KB3241765` fixed build today, on clones too, then do the compromise review: this one was used before it was fixed.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
