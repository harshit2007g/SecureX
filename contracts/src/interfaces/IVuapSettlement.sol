// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

interface IVuapSettlement {
    enum SessionStatus {
        None,
        Active,
        Settling,
        Disputed,
        Closed
    }

    struct SessionConfig {
        bytes32 sessionId;
        address agent;
        address gateway;
        address provider;
        uint256 maxBudget;
        uint64 expiry;
        uint64 disputeWindow;
        bytes32 pricingPolicyHash;
        bytes32 meterMeasurement;
        bytes32 meterPublicKey;
    }

    struct SessionState {
        address agent;
        address gateway;
        address provider;
        uint256 maxBudget;
        uint256 deposited;
        uint256 settledAmount;
        uint64 expiry;
        uint64 disputeWindow;
        bytes32 pricingPolicyHash;
        bytes32 meterMeasurement;
        bytes32 meterPublicKey;
        SessionStatus status;
    }

    struct SettlementCheckpoint {
        address submitter;
        uint256 cumulativeBillable;
        uint64 finalSequence;
        bytes32 merkleRoot;
        bytes32 finalReceiptHash;
        uint64 submittedAt;
        uint64 challengeDeadline;
        bool finalized;
    }

    event SessionOpened(
        bytes32 indexed sessionId,
        address indexed agent,
        address indexed provider,
        address gateway,
        uint256 maxBudget,
        uint64 expiry,
        uint64 disputeWindow,
        bytes32 meterMeasurement,
        bytes32 meterPublicKey
    );

    event SessionExpiredRefunded(
        bytes32 indexed sessionId,
        address indexed agent,
        uint256 refundAmount
    );

    event SettlementSubmitted(
        bytes32 indexed sessionId,
        address indexed submitter,
        uint256 cumulativeBillable,
        uint64 finalSequence,
        bytes32 merkleRoot,
        bytes32 finalReceiptHash,
        uint64 challengeDeadline
    );

    event SettlementFinalized(
        bytes32 indexed sessionId,
        address indexed provider,
        address indexed agent,
        uint256 providerPayout,
        uint256 agentRefund
    );

    function openSession(SessionConfig calldata config) external payable;
    function refundExpiredSession(bytes32 sessionId) external;
    function submitSettlement(
        bytes32 sessionId,
        uint256 cumulativeBillable,
        uint64 finalSequence,
        bytes32 merkleRoot,
        bytes32 finalReceiptHash
    ) external;
    function finalizeSettlement(bytes32 sessionId) external;
    function getSession(bytes32 sessionId) external view returns (SessionState memory);
    function getCheckpoint(bytes32 sessionId) external view returns (SettlementCheckpoint memory);
    function computeSessionCommitment(SessionConfig calldata config) external pure returns (bytes32);
}