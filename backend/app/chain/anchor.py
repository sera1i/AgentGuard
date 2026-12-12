"""Chain anchoring worker/service for pending chain records."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.chain.evm import EVMAnchorClient
from app.config import Settings, get_settings
from app.db.models import ChainRecord


def anchor_pending_records(
    db: Session, settings: Settings | None = None, limit: int = 50
) -> dict[str, int]:
    """Anchor pending records.

    - tester mode: marks records CONFIRMED locally (deterministic, no RPC dependency)
    - rpc mode: submits real transactions via web3.py to configured contract
    """
    cfg = settings or get_settings()
    rows = list(
        db.scalars(
            select(ChainRecord)
            .where(ChainRecord.status == "PENDING")
            .order_by(ChainRecord.created_at.asc())
            .limit(limit)
            .with_for_update(skip_locked=True)
        )
    )
    if not rows:
        return {"processed": 0, "confirmed": 0, "failed": 0}

    confirmed = 0
    failed = 0

    if cfg.eth_mode == "rpc":
        client = EVMAnchorClient(cfg)
        for rec in rows:
            try:
                chain_hash, chain_ts, exists = client.get_record(rec.record_id_hex)
                if exists:
                    if chain_hash.lower() != rec.payload_hash_hex.lower():
                        raise RuntimeError("On-chain hash mismatch for existing recordId")
                    rec.status = "CONFIRMED"
                    rec.on_chain_timestamp = chain_ts
                    rec.contract_address = client.contract_address
                    rec.last_error = None
                    rec.attempts += 1
                    rec.confirmed_at = rec.confirmed_at or datetime.now(UTC)
                    confirmed += 1
                    db.commit()
                    continue

                result = client.anchor(rec.record_id_hex, rec.payload_hash_hex)
                rec.status = "CONFIRMED"
                rec.tx_hash = result.tx_hash
                rec.block_number = result.block_number
                rec.on_chain_timestamp = result.on_chain_timestamp
                rec.contract_address = result.contract_address
                rec.last_error = None
                rec.attempts += 1
                rec.confirmed_at = datetime.now(UTC)
                confirmed += 1
            except Exception as exc:
                rec.status = "FAILED"
                rec.last_error = str(exc)[:1000]
                rec.attempts += 1
                failed += 1
            db.commit()
        return {"processed": len(rows), "confirmed": confirmed, "failed": failed}

    # tester mode (local verifiable without real chain)
    now = datetime.now(UTC)
    for rec in rows:
        rec.status = "CONFIRMED"
        rec.attempts += 1
        rec.contract_address = rec.contract_address or (
            cfg.eth_contract_address or "0x" + "11" * 20
        )
        rec.tx_hash = rec.tx_hash or ("0x" + "cd" * 32)
        rec.block_number = rec.block_number or 1
        rec.on_chain_timestamp = rec.on_chain_timestamp or int(now.timestamp())
        rec.confirmed_at = rec.confirmed_at or now
        confirmed += 1
    db.commit()
    return {"processed": len(rows), "confirmed": confirmed, "failed": failed}
