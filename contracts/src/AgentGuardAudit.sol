// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title AgentGuardAudit
/// @notice Stores tamper-evident SHA-256 record hashes only (no PII/log payloads).
contract AgentGuardAudit {
    struct Record {
        bytes32 dataHash;
        uint256 timestamp;
        bool exists;
    }

    address public immutable backendWriter;
    mapping(bytes32 => Record) private records;

    event HashRecorded(bytes32 indexed recordId, bytes32 dataHash, uint256 timestamp);

    error OnlyBackendWriter();
    error ZeroRecordId();
    error RecordAlreadyExists();

    constructor(address _backendWriter) {
        require(_backendWriter != address(0), "backendWriter required");
        backendWriter = _backendWriter;
    }

    modifier onlyBackendWriter() {
        if (msg.sender != backendWriter) revert OnlyBackendWriter();
        _;
    }

    function recordHash(bytes32 recordId, bytes32 dataHash) external onlyBackendWriter {
        if (recordId == bytes32(0)) revert ZeroRecordId();
        if (records[recordId].exists) revert RecordAlreadyExists();

        records[recordId] = Record({
            dataHash: dataHash,
            timestamp: block.timestamp,
            exists: true
        });

        emit HashRecorded(recordId, dataHash, block.timestamp);
    }

    function getRecord(bytes32 recordId)
        external
        view
        returns (bytes32 dataHash, uint256 timestamp, bool exists)
    {
        Record memory r = records[recordId];
        return (r.dataHash, r.timestamp, r.exists);
    }
}
