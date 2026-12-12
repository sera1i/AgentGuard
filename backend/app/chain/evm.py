"""Optional web3.py client for AgentGuardAudit contract (Sepolia/local RPC)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.config import Settings


@dataclass
class AnchorResult:
    tx_hash: str
    block_number: int | None
    on_chain_timestamp: int | None
    contract_address: str


class EVMAnchorClient:
    """Small web3.py wrapper. Imported lazily so local tester mode works without web3 deps."""

    def __init__(self, settings: Settings) -> None:
        try:
            from web3 import Web3  # type: ignore
        except Exception as exc:  # pragma: no cover - depends on optional dep
            raise RuntimeError("web3.py is required for ETH_MODE=rpc") from exc

        if not settings.eth_rpc_url:
            raise RuntimeError("ETH_RPC_URL is required for ETH_MODE=rpc")
        if not settings.eth_contract_address:
            raise RuntimeError("ETH_CONTRACT_ADDRESS is required for ETH_MODE=rpc")
        if not settings.eth_backend_private_key:
            raise RuntimeError("ETH_BACKEND_PRIVATE_KEY is required for ETH_MODE=rpc")

        self.w3 = Web3(Web3.HTTPProvider(settings.eth_rpc_url, request_kwargs={"timeout": 20}))
        self.contract_address = self.w3.to_checksum_address(settings.eth_contract_address)
        self.account = self.w3.eth.account.from_key(
            settings.eth_backend_private_key.get_secret_value()
        )
        self.chain_id = int(settings.eth_chain_id)
        self.abi: list[dict[str, Any]] = [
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
        ]
        self.contract = self.w3.eth.contract(address=self.contract_address, abi=self.abi)

    @staticmethod
    def _to_bytes32(hex_str: str) -> bytes:
        s = hex_str.lower().removeprefix("0x")
        b = bytes.fromhex(s)
        if len(b) != 32:
            raise ValueError(f"Expected 32-byte hex value, got {len(b)} bytes")
        return b

    def get_record(self, record_id_hex: str) -> tuple[str, int, bool]:
        data_hash, ts, exists = self.contract.functions.getRecord(
            self._to_bytes32(record_id_hex)
        ).call()
        return ("0x" + bytes(data_hash).hex(), int(ts), bool(exists))

    def anchor(self, record_id_hex: str, payload_hash_hex: str) -> AnchorResult:
        fn = self.contract.functions.recordHash(
            self._to_bytes32(record_id_hex), self._to_bytes32(payload_hash_hex)
        )
        nonce = self.w3.eth.get_transaction_count(self.account.address, "pending")
        tx = fn.build_transaction(
            {
                "from": self.account.address,
                "nonce": nonce,
                "chainId": self.chain_id,
                "gas": 250000,
                "gasPrice": self.w3.eth.gas_price,
            }
        )
        signed = self.account.sign_transaction(tx)
        tx_hash = self.w3.eth.send_raw_transaction(signed.raw_transaction)
        tx_hash_hex = "0x" + bytes(tx_hash).hex() if not isinstance(tx_hash, str) else tx_hash
        try:
            receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)
        except Exception as exc:
            chain_hash, chain_ts, exists = self.get_record(record_id_hex)
            if exists and chain_hash.lower() == payload_hash_hex.lower():
                return AnchorResult(
                    tx_hash=tx_hash_hex,
                    block_number=None,
                    on_chain_timestamp=chain_ts,
                    contract_address=self.contract_address,
                )
            raise RuntimeError(f"Anchor receipt wait failed for {tx_hash_hex}: {exc}") from exc
        if int(receipt.get("status", 0)) != 1:
            raise RuntimeError(f"Anchor transaction reverted: {tx_hash_hex}")
        block = self.w3.eth.get_block(receipt["blockNumber"])
        return AnchorResult(
            tx_hash=tx_hash_hex,
            block_number=int(receipt["blockNumber"]),
            on_chain_timestamp=int(block.get("timestamp", 0)),
            contract_address=self.contract_address,
        )
