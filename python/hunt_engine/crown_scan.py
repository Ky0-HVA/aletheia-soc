"""List the crown-jewel candidates the platform learned from logs (decision 2 — config from logs).

For SOC-as-a-Service a tenant rarely fills the crown-jewels ConfigMap, so the platform infers what
its assets are from `soc.assets` — the products/vendors seen per host over the last 14 days.
Product-confirmed candidates (a product string in the host's own logs) are the ones allowed to raise
severity; hostname-pattern-only candidates are context. This lists both so an operator can review,
and optionally confirm the important ones into the ConfigMap.

    python -m hunt_engine.crown_scan [tenant_id]
"""
import sys

from hunt_engine import ch

try:
    from agents import crown_jewels
except Exception:                                                # noqa: BLE001
    crown_jewels = None


def main() -> int:
    if crown_jewels is None:
        print("agents.crown_jewels unavailable in this image")
        return 1
    tenant = sys.argv[1] if len(sys.argv) > 1 else ""
    where = "WHERE tenant_id = {t:String}" if tenant else ""
    try:
        rows = ch.client().query(
            f"SELECT tenant_id, device_key, products FROM soc.assets {where} "
            f"ORDER BY tenant_id, device_key",
            parameters={"t": tenant} if tenant else {}).result_rows
    except Exception as e:                                        # noqa: BLE001
        print(f"query failed: {e!r}")
        return 1

    confirmed, contextual = [], []
    for tid, asset, products in rows:
        hits = crown_jewels.infer(str(asset), (), list(products or []))
        if not hits:
            continue
        top = hits[0]
        (confirmed if top.get("confirmed_by_product") else contextual).append(
            (tid, asset, top["label"], top["criticality"], "; ".join(top["evidence"])))

    print(f"PRODUCT-CONFIRMED crown jewels (can raise severity): {len(confirmed)}")
    for tid, asset, label, crit, ev in sorted(confirmed, key=lambda x: -x[3]):
        print(f"  {tid}/{asset:28} {label:34} {crit:3}  [{ev}]")
    print(f"\nHOSTNAME-PATTERN candidates (context only — confirm if real): {len(contextual)}")
    for tid, asset, label, crit, ev in sorted(contextual, key=lambda x: -x[3])[:40]:
        print(f"  {tid}/{asset:28} {label:34} {crit:3}  [{ev}]")
    print("\nConfirm the important ones in the tenant's file of the aletheia-crown-jewels ConfigMap "
          "(`<tenant>.txt`, `<asset> : <role>`; written with `make tenant-facts-set STORE=crown-jewels`) "
          "to make them operator-authoritative.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
