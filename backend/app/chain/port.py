"""Chain anchoring port interface and M1 pending-queue implementation."""

import re
from typing import Literal, Protocol
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.chain.hashing import derive_record_id_hex
from app.db.models import ChainRecord

_HEX64_RE = re.compile(r"^0x[0-9a-f]{64}$")

RecordType = Literal["REQUEST_LOG", "PERMISSION_CHANGE"]


class ChainAnchorPort(Protocol):
    """Port used by gateway and registry services to enqueue tamper-evident hashes."""

    def enqueue_record(
        self,
        session: Session,
        record_type: RecordType,
        target_id: UUID,
        canonical_hash: str,
    ) -> ChainRecord:
        """Persist a pending chain record within the caller's transaction."""


class PendingChainAnchorPort:
    """Default M1/M2 ChainAnchorPort that enqueues PENDING rows for M3 on-chain anchoring."""

    def enqueue_record(
        self,
        session: Session,
        record_type: RecordType,
        target_id: UUID,
        canonical_hash: str,
    ) -> ChainRecord:
        if not _HEX64_RE.match(canonical_hash):
            raise ValueError(
                f"canonical_hash must be 0x-prefixed 64 lowercase hex chars, got {canonical_hash!r}"
            )

        existing = session.scalar(
            select(ChainRecord).where(
                ChainRecord.record_type == record_type,
                ChainRecord.target_id == target_id,
            )
        )
        if existing is not None:
            return existing

        record = ChainRecord(
            id=uuid4(),
            record_type=record_type,
            target_id=target_id,
            record_id_hex=derive_record_id_hex(record_type, target_id),
            payload_hash_hex=canonical_hash,
            status="PENDING",
            attempts=0,
        )
        session.add(record)
        session.flush()
        return record
