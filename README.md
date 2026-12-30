# Intune Win32 Detection Lab

Offline Win32 detection-rule evaluator — file/registry/script contract simulation with AND logic and WOW64 warnings. No tenant.

By EndpointAdm. Offline tool: **no Microsoft tenant, no credentials, no network calls.** Python 3 standard library only.

## What it does

Evaluates Win32 detection rules against a simulated device state in JSON: file existence/version, registry value, and the script contract (exit 0 + stdout + empty stderr = detected). Rules combine with AND logic. Warns on WOW64 System32/SysWOW64 and registry-view traps, and explains common installer return codes (3010, 1618, 1603, 0x80070643...).

## Run

```bash
python3 detection_lab.py examples/example.json --return-code 3010
```

Exit codes and options: `python3 <tool>.py --help` (see file in this repo).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Honest limitations

Simulation only: it does not run your installer, script, or the Intune Management Extension, and version comparison is string-based. Prove detection on a real pilot device before fleet assignment.

Not live-tenant tested. Adapt to your environment, pilot ring first, and verify against current Microsoft Learn guidance before production use.
