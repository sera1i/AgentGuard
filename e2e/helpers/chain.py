"""Opaque-box Ethereum / EVM smart contract verification helper (`web3.py` + inline ABI)."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from typing import Any

from eth_account import Account
from web3 import Web3
from web3.exceptions import ContractLogicError, Web3Exception, Web3RPCError

AGENT_GUARD_AUDIT_ABI: list[dict[str, Any]] = [
    {
        "anonymous": False,
        "inputs": [
            {"indexed": True, "internalType": "bytes32", "name": "recordId", "type": "bytes32"},
            {"indexed": False, "internalType": "bytes32", "name": "dataHash", "type": "bytes32"},
            {"indexed": False, "internalType": "uint256", "name": "timestamp", "type": "uint256"},
        ],
        "name": "HashRecorded",
        "type": "event",
    },
    {
        "inputs": [],
        "name": "backendWriter",
        "outputs": [{"internalType": "address", "name": "", "type": "address"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [{"internalType": "bytes32", "name": "recordId", "type": "bytes32"}],
        "name": "getRecord",
        "outputs": [
            {"internalType": "bytes32", "name": "dataHash", "type": "bytes32"},
            {"internalType": "uint256", "name": "timestamp", "type": "uint256"},
            {"internalType": "bool", "name": "exists", "type": "bool"},
        ],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [
            {"internalType": "bytes32", "name": "recordId", "type": "bytes32"},
            {"internalType": "bytes32", "name": "dataHash", "type": "bytes32"},
        ],
        "name": "recordHash",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function",
    },
]


def compute_record_id(record_type: str, target_id: str) -> bytes:
    """Compute deterministic 32-byte `recordId = sha256(f'{record_type}:{target_id}')`."""
    return hashlib.sha256(f"{record_type}:{target_id}".encode("utf-8")).digest()


def compute_record_id_hex(record_type: str, target_id: str) -> str:
    """Compute 0x-prefixed hex `recordId`."""
    return "0x" + compute_record_id(record_type, target_id).hex()


def normalize_bytes32(value: bytes | str) -> bytes:
    """Convert a 0x-hex string, plain 64-hex string, or bytes into exact 32 bytes."""
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    elif isinstance(value, str):
        cleaned = value.strip()
        if cleaned.startswith(("0x", "0X")):
            cleaned = cleaned[2:]
        raw = bytes.fromhex(cleaned)
    else:
        raise TypeError(f"Expected bytes or hex str for bytes32, got {type(value).__name__}")
    if len(raw) != 32:
        raise ValueError(f"Expected 32 bytes for bytes32, got {len(raw)} bytes")
    return raw


class EVMVerifierClient:
    """Opaque-box `web3.py` verifier for `AgentGuardAudit.sol`."""

    def __init__(self, rpc_url: str, contract_address: str = "") -> None:
        self.rpc_url = rpc_url
        self.w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 10}))
        self.contract_address = (
            Web3.to_checksum_address(contract_address) if contract_address else ""
        )
        self._contract = (
            self.w3.eth.contract(address=self.contract_address, abi=AGENT_GUARD_AUDIT_ABI)
            if self.contract_address
            else None
        )

    def _require_contract(self) -> Any:
        if self._contract is None or not self.contract_address:
            raise ValueError("ETH_CONTRACT_ADDRESS is not configured on EVMVerifierClient")
        return self._contract

    def is_connected(self) -> bool:
        try:
            return bool(self.w3.is_connected())
        except Exception:
            return False

    def backend_writer(self) -> str:
        contract = self._require_contract()
        return Web3.to_checksum_address(contract.functions.backendWriter().call())

    def get_record(self, record_type: str, target_id: str) -> tuple[str, int, bool]:
        return self.get_record_by_id(compute_record_id(record_type, target_id))

    def get_record_by_id(self, record_id: bytes | str) -> tuple[str, int, bool]:
        contract = self._require_contract()
        rid = normalize_bytes32(record_id)
        data_hash, timestamp, exists = contract.functions.getRecord(rid).call()
        return ("0x" + bytes(data_hash).hex(), int(timestamp), bool(exists))

    def _assert_call_reverts(
        self,
        fn: Any,
        *,
        from_address: str,
        private_key: str | None = None,
        description: str,
    ) -> None:
        sender = Web3.to_checksum_address(from_address)
        reverted = False
        try:
            fn.call({"from": sender})
        except (ContractLogicError, Web3RPCError, Web3Exception, ValueError):
            reverted = True

        if not reverted:
            raise AssertionError(f"Expected EVM call to revert ({description}), but it succeeded.")

        # If caller supplied a funded private key, also verify real signed tx reverts on-chain.
        if private_key:
            balance = self.w3.eth.get_balance(sender)
            if balance > 0:
                tx = fn.build_transaction(
                    {
                        "from": sender,
                        "nonce": self.w3.eth.get_transaction_count(sender),
                        "gas": 200_000,
                        "gasPrice": self.w3.eth.gas_price,
                    }
                )
                signed = Account.sign_transaction(tx, private_key)
                tx_reverted = False
                try:
                    tx_hash = self.w3.eth.send_raw_transaction(signed.raw_transaction)
                    receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=15)
                    if int(receipt["status"]) == 0:
                        tx_reverted = True
                except (ContractLogicError, Web3RPCError, Web3Exception, ValueError):
                    tx_reverted = True
                if not tx_reverted:
                    raise AssertionError(
                        f"Expected signed transaction to revert ({description}), but receipt succeeded."
                    )

    def assert_non_backend_write_reverts(
        self,
        record_id: bytes | str,
        data_hash: bytes | str,
        non_backend_private_key: str,
    ) -> None:
        """Assert `recordHash` called from a non-backend account reverts (`onlyBackendWriter`)."""
        contract = self._require_contract()
        acct = Account.from_key(non_backend_private_key)
        writer = self.backend_writer()
        if acct.address.lower() == writer.lower():
            raise ValueError(
                "non_backend_private_key resolves to the backendWriter address itself."
            )
        fn = contract.functions.recordHash(
            normalize_bytes32(record_id),
            normalize_bytes32(data_hash),
        )
        self._assert_call_reverts(
            fn,
            from_address=acct.address,
            private_key=non_backend_private_key,
            description="non-backend recordHash write",
        )

    def assert_zero_record_id_reverts(
        self,
        data_hash: bytes | str,
        *,
        writer_private_key: str | None = None,
    ) -> None:
        """Assert `recordHash(bytes32(0), dataHash)` reverts even from `backendWriter`."""
        contract = self._require_contract()
        writer = (
            Account.from_key(writer_private_key).address
            if writer_private_key
            else self.backend_writer()
        )
        fn = contract.functions.recordHash(b"\x00" * 32, normalize_bytes32(data_hash))
        self._assert_call_reverts(
            fn,
            from_address=writer,
            private_key=writer_private_key,
            description="zero recordId write",
        )

    def assert_duplicate_record_id_reverts(
        self,
        record_id: bytes | str,
        data_hash: bytes | str,
        *,
        writer_private_key: str | None = None,
    ) -> None:
        """Assert overwriting an already-recorded `recordId` reverts even from `backendWriter`."""
        contract = self._require_contract()
        rid = normalize_bytes32(record_id)
        _, _, exists = self.get_record_by_id(rid)
        if not exists:
            raise AssertionError(
                f"Cannot test duplicate revert: recordId 0x{rid.hex()} does not exist yet."
            )
        writer = (
            Account.from_key(writer_private_key).address
            if writer_private_key
            else self.backend_writer()
        )
        fn = contract.functions.recordHash(rid, normalize_bytes32(data_hash))
        self._assert_call_reverts(
            fn,
            from_address=writer,
            private_key=writer_private_key,
            description="duplicate recordId overwrite",
        )

    def assert_zero_pii_on_chain(
        self,
        tx_hash: str,
        forbidden_substrings: Iterable[str],
    ) -> None:
        """Assert tx calldata and receipt event logs contain no forbidden PII/log strings."""
        tx = self.w3.eth.get_transaction(tx_hash)
        receipt = self.w3.eth.get_transaction_receipt(tx_hash)
        if int(receipt["status"]) != 1:
            raise AssertionError(f"Transaction {tx_hash} failed with status={receipt['status']}")

        raw_chunks: list[bytes] = [bytes(tx["input"])]
        for log in receipt["logs"]:
            raw_chunks.append(bytes(log["data"]))
            for topic in log["topics"]:
                raw_chunks.append(bytes(topic))

        combined_bytes = b"".join(raw_chunks)
        combined_text = combined_bytes.decode("utf-8", errors="ignore").lower()
        combined_hex = combined_bytes.hex().lower()

        for item in forbidden_substrings:
            if not item:
                continue
            needle = item.lower()
            needle_hex = item.encode("utf-8").hex().lower()
            if needle in combined_text or needle_hex in combined_hex:
                raise AssertionError(
                    f"Forbidden PII/plaintext substring {item!r} leaked on-chain in tx {tx_hash}"
                )
