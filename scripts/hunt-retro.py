#!/usr/bin/env python3
"""Start a retro-hunt sweep and wait for it, without guessing how long it takes.

Runs INSIDE the hunt-engine pod (`kubectl exec -i … -- python - …`), so it talks to localhost.

The previous client POSTed to a synchronous /retro and waited on the socket, which meant picking a
read timeout for a workload that grows with the estate: one IRIS case per finding at roughly 20s
each. When the guess ran out, httpx raised ReadTimeout, the connection was dropped, the sweep
carried on in the pod, and the caller reported a failure. Raising the number only moves the cliff.

So the wait is no longer a guess about the sweep — it is a budget for how long THIS CALLER is
willing to block, and running past it is reported as what it is rather than as a fault. The three
outcomes are kept apart deliberately, because collapsing them is the defect this replaces:

    0   the sweep finished       — summary printed
    1   something is actually broken (start refused, sweep raised, status unreachable)
    64  the arguments were refused (not a number, or a 4xx from /retro) — the command line, not the service
    75  still running when the budget ran out — NOT a failure; it continues in the pod

Usage:  python - [ingest_days=N] [horizon_days=N] [budget=S] [poll=S] [base=URL]
"""
import sys
import time

import httpx

DEFAULTS = {"budget": "3600", "poll": "15", "base": "http://localhost:8080"}
EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_STILL_RUNNING = 0, 1, 64, 75


def main(argv: list[str]) -> int:
    q = dict(a.split("=", 1) for a in argv if "=" in a)
    try:
        budget = float(q.pop("budget", DEFAULTS["budget"]))
        poll = float(q.pop("poll", DEFAULTS["poll"]))
    except ValueError as e:
        print(f"  ✗ budget/poll must be seconds ({e})")
        return EXIT_USAGE
    base = q.pop("base", DEFAULTS["base"]).rstrip("/")

    try:
        r = httpx.post(base + "/retro", params=q, timeout=30)
    except Exception as e:                                   # noqa: BLE001
        print(f"  ✗ cannot reach the hunt scheduler: {e!r}")
        print("    That is a broken component, not a slow sweep. Check: "
              "kubectl -n aletheia get pod -l app=hunt-engine")
        return EXIT_FAIL

    if r.status_code == 409:
        print(f"  a sweep is already running — waiting for it instead: {r.text}")
    elif r.status_code == 202:
        print(f"  sweep started: {r.text}")
    elif 400 <= r.status_code < 500:
        print(f"  ✗ /retro refused the arguments {q}: HTTP {r.status_code} {r.text}")
        return EXIT_USAGE
    else:
        print(f"  ✗ /retro refused to start: HTTP {r.status_code} {r.text}")
        return EXIT_FAIL

    t0 = time.time()
    while True:
        try:
            s = httpx.get(base + "/retro/status", timeout=30).json()
        except Exception as e:                               # noqa: BLE001
            print(f"  ✗ lost the scheduler while waiting: {e!r}")
            return EXIT_FAIL

        if not s.get("running"):
            if s.get("error"):
                print(f"  ✗ the sweep raised: {s['error']}")
                return EXIT_FAIL
            print(f"  ✅ sweep done — {s.get('summary')}")
            return EXIT_OK

        waited = int(time.time() - t0)
        if waited >= budget:
            print(f"\n  ⚠ still running after {waited}s, which is the budget this caller was given "
                  f"— NOT a failure.")
            print("    It keeps going in the pod. Watch it finish:")
            print("        kubectl -n aletheia logs -f deploy/hunt-engine -c scheduler "
                  "| grep -E '\\[hunt |\\[retro '")
            print("    Or wait longer:  make hunt-retro TIMEOUT=7200")
            return EXIT_STILL_RUNNING

        print(f"  … sweep running {s.get('elapsed_s', waited)}s "
              f"(waited {waited}s of {int(budget)}s)")
        time.sleep(poll)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
