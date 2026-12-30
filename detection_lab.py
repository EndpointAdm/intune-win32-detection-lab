#!/usr/bin/env python3
"""Offline Intune Win32 detection-rule evaluator (simulation, no tenant).

Input JSON describes rules plus a simulated device state. Rules combine
with AND logic, matching Intune Win32 detection behaviour. Script rules
follow the documented contract: exit code 0 AND stdout data AND empty
stderr means detected; non-zero exit or any stderr means not detected.
"""
import argparse, json, sys
from pathlib import Path

RETURN_CODES = {
    0: "Success (detected / installed, per context)",
    1707: "Success — installation completed",
    3010: "Success — reboot required (soft)",
    1641: "Success — reboot initiated (hard)",
    1618: "Another installation already in progress — retry",
    1603: "Fatal error during installation",
    1605: "Product not installed (uninstall context)",
    1619: "Installation package could not be opened",
    1620: "Installation package could not be opened (invalid)",
    1638: "Another version of the product is already installed",
    2359302: "0x80070643 — fatal error during installation (common Win32 wrapper failure)",
}

def wow64_warnings(rule, app_bitness):
    warns, path = [], (rule.get("path") or "")
    low = path.lower()
    if app_bitness == 32 and "\\system32\\" in low:
        warns.append("32-bit app checking System32: WOW64 redirects to SysWOW64 — "
                     "use Sysnative or check the 64-bit location explicitly")
    if app_bitness == 64 and "\\syswow64\\" in low:
        warns.append("64-bit app checking SysWOW64: confirm the app really installs 32-bit files there")
    if rule.get("type") == "registry" and app_bitness == 32 and "wow6432node" not in low:
        warns.append("32-bit registry view: Intune agent is 64-bit; confirm WOW6432Node vs native hive")
    return warns

def eval_rule(rule, state):
    t = rule.get("type")
    if t == "file":
        entry = state.get("files", {}).get(rule["path"])
        if entry is None: return False, "path not present in simulated state"
        if rule.get("exists_only", True) and "version" not in rule:
            return True, "path exists"
        want, have = str(rule.get("version", "")), str(entry.get("version", ""))
        op = rule.get("operator", "greater_than_or_equal")
        ok = {"equal": have == want, "greater_than_or_equal": have >= want,
              "greater_than": have > want, "less_than": have < want}.get(op, False)
        return ok, f"version {have} vs {op} {want}"
    if t == "registry":
        entry = state.get("registry", {}).get(rule["path"], {})
        have = entry.get(rule.get("value_name", ""))
        if have is None: return False, "registry value not present in simulated state"
        if "value" not in rule: return True, "registry value exists"
        return str(have) == str(rule["value"]), f"value {have!r} vs expected {rule['value']!r}"
    if t == "script":
        s = state.get("script", {})
        code, out, err = s.get("exit_code", 1), (s.get("stdout") or "").strip(), (s.get("stderr") or "").strip()
        detected = code == 0 and bool(out) and not err
        return detected, f"exit={code} stdout={'yes' if out else 'empty'} stderr={'present' if err else 'empty'}"
    return False, f"unknown rule type {t!r}"

def evaluate(spec):
    state, bitness = spec.get("state", {}), spec.get("app_bitness", 64)
    results = []
    for rule in spec.get("rules", []):
        ok, why = eval_rule(rule, state)
        results.append({"rule": rule, "detected": ok, "reason": why,
                        "warnings": wow64_warnings(rule, bitness)})
    overall = bool(results) and all(r["detected"] for r in results)  # AND logic
    return overall, results

def main(argv=None):
    p = argparse.ArgumentParser(description="Offline Win32 detection-rule lab (simulation).")
    p.add_argument("spec", help="JSON file: rules + simulated state")
    p.add_argument("--return-code", type=int, help="also explain an installer return code")
    a = p.parse_args(argv)
    try:
        spec = json.loads(Path(a.spec).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr); return 2
    overall, results = evaluate(spec)
    for r in results:
        print(f"[{'PASS' if r['detected'] else 'FAIL'}] {r['rule'].get('type')}: {r['reason']}")
        for w in r["warnings"]: print(f"  WARNING: {w}")
    print(f"Overall (AND of {len(results)} rules): {'DETECTED' if overall else 'NOT DETECTED'}")
    if a.return_code is not None:
        print(f"Return code {a.return_code}: {RETURN_CODES.get(a.return_code, 'Not in table — check vendor docs')}")
    return 0 if overall else 1

if __name__ == "__main__":
    raise SystemExit(main())
