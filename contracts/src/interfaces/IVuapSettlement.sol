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

    enum DisputeReason {
        None,
        HigherSequenceReceipt,
        BrokenHashChain,
        InvalidAcknowledgement,
        InflatedClaim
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

    struct DisputeRecord {
        address challenger;
        uint256 bond;
        DisputeReason reason;
        bytes32 evidenceHash;
        uint64 challengedAt;
        bool resolved;
        bool upheld;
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

    event SettlementChallenged(
        bytes32 indexed sessionId,
        address indexed challenger,
        DisputeReason reason,
        bytes32 evidenceHash,
        uint256 bond
    );

    event DisputeResolved(
        bytes32 indexed sessionId,
        bool upheld,
        uint256 providerPayout,
        uint256 agentRefund,
        address bondRecipient,
        uint256 bondAmount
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
    function challengeSettlement(
        bytes32 sessionId,
        DisputeReason reason,
        bytes32 evidenceHash
    ) external payable;
    function resolveDispute(
        bytes32 sessionId,
        bool upholdChallenge,
        uint256 finalBillable
    ) external;
    function finalizeSettlement(bytes32 sessionId) external;
    function getSession(bytes32 sessionId) external view returns (SessionState memory);
    function getCheckpoint(bytes32 sessionId) external view returns (SettlementCheckpoint memory);
    function getDispute(bytes32 sessionId) external view returns (DisputeRecord memory);
    function verifyReceiptInclusion(
        bytes32 sessionId,
        bytes32 receiptHash,
        bytes32[] calldata siblings,
        bool[] calldata siblingIsLeft
    ) external view returns (bool);
    function computeSessionCommitment(SessionConfig calldata config) external pure returns (bytes32);
}