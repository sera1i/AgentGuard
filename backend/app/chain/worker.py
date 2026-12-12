"""CLI worker to anchor pending chain records (for local tester or RPC mode)."""

from __future__ import annotations

import argparse
import time

from app.chain.anchor import anchor_pending_records
from app.db.session import SessionLocal


def main() -> None:
    parser = argparse.ArgumentParser(description="Anchor pending AgentGuard chain records")
    parser.add_argument("--once", action="store_true", help="Run one pass and exit")
    parser.add_argument("--loop", action="store_true", help="Run continuously")
    parser.add_argument("--interval", type=float, default=2.0, help="Loop interval seconds")
    parser.add_argument("--limit", type=int, default=50, help="Max records per pass")
    args = parser.parse_args()

    if not args.loop:
        args.once = True

    while True:
        with SessionLocal() as db:
            stats = anchor_pending_records(db, limit=args.limit)
            print(stats)
        if args.once and not args.loop:
            break
        time.sleep(max(0.2, args.interval))


if __name__ == "__main__":
    main()
