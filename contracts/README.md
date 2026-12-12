# AgentGuardAudit Contract

`AgentGuardAudit.sol` stores only immutable hash anchors for off-chain audit records:
- `recordId` (bytes32, deterministic SHA-256 id from backend)
- `dataHash` (bytes32, SHA-256 canonical payload hash)
- `timestamp` (block timestamp)

No PII, prompts, emails, or log payloads are stored on-chain.

## Functions
- `recordHash(bytes32 recordId, bytes32 dataHash)` (only `backendWriter`)
- `getRecord(bytes32 recordId) -> (bytes32 dataHash, uint256 timestamp, bool exists)`

## Local verification note
The Python backend supports `ETH_MODE=tester` for deterministic local verification without a live RPC node.
For real Sepolia anchoring, deploy this contract and configure:
- `ETH_MODE=rpc`
- `ETH_RPC_URL`
- `ETH_CONTRACT_ADDRESS`
- `ETH_BACKEND_PRIVATE_KEY`
