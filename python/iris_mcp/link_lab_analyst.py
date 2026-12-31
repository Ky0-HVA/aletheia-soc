"""Operator CLI. IRIS customer membership also confers write access in IRIS."""
import argparse
import sys

from iris_mcp.identity import link_lab_analyst


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--user-id", required=True, type=int)
    cli.add_argument("--user-uuid", required=True)
    cli.add_argument("--apply", action="store_true", help="grant the lab customer to this one declared analyst")
    args = cli.parse_args()
    try:
        print(link_lab_analyst(args.user_id, args.user_uuid, apply=args.apply))
    except Exception:
        sys.exit("UNVERIFIED: refused or unable to confirm IRIS membership")


if __name__ == "__main__":
    main()
