#!/usr/bin/env python3
"""Unstick a Terminating namespace by reading WHY it is stuck, not by assuming.

`teardown-all` used to print "a finalizer is stuck", patch every PVC's finalizers and then
force-finalize the namespace. On 2026-09-15 the API server said the opposite, in the same output
the operator was looking at:

    NamespaceDeletionContentFailure : True  · "unexpected items still remain … Resource=pods"
    NamespaceFinalizersRemaining    : False · ContentHasNoFinalizers
    NamespaceContentRemaining       : False · ContentRemoved

Finalizers were clean and PODS were the blocker. So the rescue named a cause the status denied,
took an action that could not help, and then did the one thing that must never happen while content
remains: force-finalising a namespace whose pods are still there removes the API object while the
containers may still be running on the node, leaving work nothing manages and nothing can find.

The conditions are the diagnosis. This reads them and acts on what they say:

  * content deletion failing        → name the GVR, list what is left, and force-delete PODS
                                      (grace 0), which is the targeted action for the one kind that
                                      routinely hangs after a kubelet restart;
  * content-preserving finalizers   → clear them on the PVCs, or with `--clear-finalizers` on every
                                      object NamespaceContentRemaining names — for a namespace whose
                                      whole content the caller confirmed is to go, and whose operator
                                      (the one that would clear them) is already uninstalled;
  * content genuinely gone, spec    → finalize the namespace, which is now safe because there is
    finalizers remaining              nothing left to orphan.

The controller re-reads the content on its own schedule, so after acting this waits up to
NS_RESCUE_WAIT seconds (default 60) for it before judging.

Exit 0 the namespace is gone or was never there · 1 still stuck, with the reason named · 2 the
state could not be read, which is not the same as stuck.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

KUBE = os.getenv("KUBECTL", "kubectl").split()
NS = sys.argv[1] if len(sys.argv) > 1 else os.getenv("NS", "aletheia")
FORCE_POD_GRACE = os.getenv("NS_RESCUE_POD_GRACE", "0")
WAIT_S = int(os.getenv("NS_RESCUE_WAIT", "60"))
CLEAR_ALL = "--clear-finalizers" in sys.argv[2:]


def _run(args: list, capture: bool = True) -> tuple:
    try:
        p = subprocess.run(KUBE + args, capture_output=capture, text=True, timeout=120)
        return p.returncode, (p.stdout or ""), (p.stderr or "")
    except Exception as exc:                                    # noqa: BLE001
        return 99, "", repr(exc)


def _ns_json() -> dict | None:
    rc, out, err = _run(["get", "ns", NS, "-o", "json"])
    if rc != 0:
        low = (err or "").lower()
        if "notfound" in low.replace(" ", "") or "not found" in low:
            return {}
        print(f"  ✗ UNMEASURED — the namespace state could not be read: {err.strip()[:200]}")
        sys.exit(2)
    try:
        return json.loads(out)
    except ValueError as exc:
        print(f"  ✗ UNMEASURED — `get ns -o json` did not return JSON: {exc!r}")
        sys.exit(2)


def _conditions(doc: dict) -> dict:
    return {str(c.get("type")): c for c in ((doc.get("status") or {}).get("conditions") or [])
            if isinstance(c, dict)}


def _remaining(cond: dict) -> list:
    """The resources NamespaceContentRemaining names: `Some resources are remaining: cephclusters.ceph.rook.io
    has 1 resource instances, configmaps has 2 resource instances`."""
    msg = str(cond.get("NamespaceContentRemaining", {}).get("message") or "")
    body = msg.split(":", 1)[1] if ":" in msg else ""
    return [part.split(" has ", 1)[0].strip().rstrip(".") for part in body.split(",") if " has " in part]


def main() -> int:
    doc = _ns_json()
    if not doc:
        print(f"  ✅ namespace '{NS}' is gone.")
        return 0
    phase = ((doc.get("status") or {}).get("phase") or "")
    if phase != "Terminating":
        print(f"  ℹ namespace '{NS}' is {phase or 'present'}, not Terminating — nothing to rescue.")
        return 0

    cond = _conditions(doc)
    content_fail = cond.get("NamespaceDeletionContentFailure", {})
    fin_remaining = cond.get("NamespaceFinalizersRemaining", {})
    print(f"  namespace '{NS}' is Terminating. What the API server says, verbatim:")
    for name in ("NamespaceDeletionContentFailure", "NamespaceContentRemaining",
                 "NamespaceFinalizersRemaining", "NamespaceDeletionDiscoveryFailure"):
        c = cond.get(name)
        if c:
            print(f"    {name:<34} {str(c.get('status')):<6} {str(c.get('message'))[:120]}")

    acted = False
    if str(content_fail.get("status")) == "True":
        msg = str(content_fail.get("message") or "")
        kind = msg.rsplit("Resource=", 1)[-1].strip() if "Resource=" in msg else ""
        print(f"  → CONTENT is the blocker, not finalizers. Remaining kind: {kind or 'unnamed'}")
        if kind:
            rc, out, _ = _run(["-n", NS, "get", kind, "-o", "wide"])
            if rc == 0 and out.strip():
                for line in out.strip().splitlines()[:20]:
                    print(f"      {line}")
        if kind == "pods":
            print(f"  → force-deleting the remaining pods (grace {FORCE_POD_GRACE}). If they do not "
                  f"go, the node is the problem: `kubectl get nodes` and the kubelet's journal.")
            _run(["-n", NS, "delete", "pod", "--all",
                  f"--grace-period={FORCE_POD_GRACE}", "--force"], capture=False)
            acted = True
        else:
            print(f"  ✗ this rescue does not force-delete `{kind or 'that kind'}` on its own — "
                  f"deleting content it cannot reason about is how a teardown loses data it was "
                  f"asked to keep. Inspect the rows above and remove them deliberately.")
            return 1

    if str(fin_remaining.get("status")) == "True":
        kinds = _remaining(cond) if CLEAR_ALL else ["pvc"]
        print(f"  → content-preserving finalizers remain; clearing them on every {', '.join(kinds) or '(none named)'}"
              f"{' left — the caller confirmed all of it goes' if CLEAR_ALL else ' that carries one'}.")
        for kind in kinds:
            rc, out, _ = _run(["-n", NS, "get", kind, "-o", "name"])
            for ref in (out or "").split():
                _run(["-n", NS, "patch", ref, "--type=merge",
                      "-p", '{"metadata":{"finalizers":null}}'])
        acted = True

    deadline = time.monotonic() + WAIT_S
    finalised = still_content = False
    while True:
        doc = _ns_json()
        if not doc:
            print(f"  ✅ namespace '{NS}' is gone.")
            return 0
        cond = _conditions(doc)
        still_content = str(cond.get("NamespaceDeletionContentFailure", {}).get("status")) == "True"
        content_gone = str(cond.get("NamespaceContentRemaining", {}).get("status")) == "False"
        if not (still_content or finalised) and content_gone and (doc.get("spec") or {}).get("finalizers"):
            print("  → content is gone and the namespace's own finalizer remains; finalising it now, "
                  "which is safe because there is nothing left to orphan.")
            doc["spec"]["finalizers"] = []
            try:
                subprocess.run(KUBE + ["replace", "--raw", f"/api/v1/namespaces/{NS}/finalize", "-f", "-"],
                               input=json.dumps(doc), text=True, capture_output=True, timeout=60)
            except Exception as exc:                            # noqa: BLE001
                print(f"  ⚠ finalize call failed: {exc!r}")
            finalised = acted = True
        if time.monotonic() >= deadline:
            break
        time.sleep(5)

    if still_content:
        print(f"  ✗ '{NS}' is STILL blocked on content. NOT force-finalising: that would delete the "
              f"namespace object while its pods are still on the node, leaving containers nothing "
              f"manages and nothing can find. Fix the content first — `kubectl get nodes` if the "
              f"pods will not die, since a kubelet that never confirms a kill is the usual cause.")
        return 1
    print(f"  ✗ '{NS}' is still Terminating{' after the actions above' if acted else ''}. "
          f"The conditions printed at the top are the diagnosis; nothing here guessed past them.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
