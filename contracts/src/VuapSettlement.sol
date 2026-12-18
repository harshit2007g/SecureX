// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IVuapSettlement} from "./interfaces/IVuapSettlement.sol";

/// @title VuapSettlement
/// @notice Escrow, session registry, optimistic settlement, and dispute resolution for VUAP.
contract VuapSettlement is IVuapSettlement {
    error SessionAlreadyExists(bytes32 sessionId);
    error SessionNotFound(bytes32 sessionId);
    error InvalidBudget();
    error InvalidAddresses();
    error InvalidExpiry();
    error InvalidDisputeWindow();
    error DepositMismatch(uint256 expected, uint256 actual);
    error SessionNotActive(bytes32 sessionId, SessionStatus current);
    error SessionNotSettling(bytes32 sessionId, SessionStatus current);
    error SessionNotDisputed(bytes32 sessionId, SessionStatus current);
    error SessionNotExpired(bytes32 sessionId, uint64 expiry, uint256 currentTime);
    error UnauthorizedSubmitter(address caller);
    error UnauthorizedArbiter(address caller);
    error SettlementExceedsBudget(uint256 attempted, uint256 maxBudget);
    error InvalidFinalReceiptHash();
    error ChallengeWindowActive(uint64 deadline, uint256 currentTime);
    error ChallengeWindowClosed(uint64 deadline, uint256 currentTime);
    error InvalidDisputeReason();
    error InvalidEvidenceHash();
    error InsufficientChallengeBond(uint256 required, uint256 provided);
    error SettlementAlreadyFinalized(bytes32 sessionId);
    error TransferFailed();

    uint64 public constant MIN_DISPUTE_WINDOW = 60;
    uint64 public constant MAX_DISPUTE_WINDOW = 30 days;
    uint256 public constant CHALLENGE_BOND = 0.05 ether;

    bytes private constant TAG_MERKLE_LEAF = "VUAP:MERKLE:LEAF:v1";
    bytes private constant TAG_MERKLE_NODE = "VUAP:MERKLE:NODE:v1";

    address public immutable arbiter;

    mapping(bytes32 => SessionState) internal _sessions;
    mapping(bytes32 => SettlementCheckpoint) internal _checkpoints;
    mapping(bytes32 => DisputeRecord) internal _disputes;

    constructor(address arbiter_) {
        if (arbiter_ == address(0)) revert InvalidAddresses();
        arbiter = arbiter_;
    }

    /// @notice Opens a new escrow-backed VUAP session funded in native ETH.
    function openSession(SessionConfig calldata config) external payable override {
        if (_sessions[config.sessionId].status != SessionStatus.None) {
            revert SessionAlreadyExists(config.sessionId);
        }
        if (config.agent == address(0) || config.gateway == address(0) || config.provider == address(0)) {
            revert InvalidAddresses();
        }
        if (config.maxBudget == 0) {
            revert InvalidBudget();
        }
        if (config.expiry <= block.timestamp) {
            revert InvalidExpiry();
        }
        if (config.disputeWindow < MIN_DISPUTE_WINDOW || config.disputeWindow > MAX_DISPUTE_WINDOW) {
            revert InvalidDisputeWindow();
        }
        if (msg.value != config.maxBudget) {
            revert DepositMismatch(config.maxBudget, msg.value);
        }

        _sessions[config.sessionId] = SessionState({
            agent: config.agent,
            gateway: config.gateway,
            provider: config.provider,
            maxBudget: config.maxBudget,
            deposited: msg.value,
            settledAmount: 0,
            expiry: config.expiry,
            disputeWindow: config.disputeWindow,
            pricingPolicyHash: config.pricingPolicyHash,
            meterMeasurement: config.meterMeasurement,
            meterPublicKey: config.meterPublicKey,
            status: SessionStatus.Active
        });

        emit SessionOpened(
            config.sessionId,
            config.agent,
            config.provider,
            config.gateway,
            config.maxBudget,
            config.expiry,
            config.disputeWindow,
            config.meterMeasurement,
            config.meterPublicKey
        );
    }

    /// @notice Refunds the full escrow to the agent if a session expires with no settlement submitted.
    function refundExpiredSession(bytes32 sessionId) external override {
        SessionState storage s = _sessions[sessionId];
        if (s.status == SessionStatus.None) {
            revert SessionNotFound(sessionId);
        }
        if (s.status != SessionStatus.Active) {
            revert SessionNotActive(sessionId, s.status);
        }
        if (block.timestamp <= s.expiry) {
            revert SessionNotExpired(sessionId, s.expiry, block.timestamp);
        }

        uint256 refundAmount = s.deposited - s.settledAmount;
        s.deposited = 0;
        s.status = SessionStatus.Closed;

        emit SessionExpiredRefunded(sessionId, s.agent, refundAmount);
        _safeTransferETH(s.agent, refundAmount);
    }

    /// @notice Submits an optimistic settlement checkpoint to start the challenge window.
    function submitSettlement(
        bytes32 sessionId,
        uint256 cumulativeBillable,
        uint64 finalSequence,
        bytes32 merkleRoot,
        bytes32 finalReceiptHash
    ) external override {
        SessionState storage s = _sessions[sessionId];
        if (s.status == SessionStatus.None) {
            revert SessionNotFound(sessionId);
        }
        if (s.status != SessionStatus.Active) {
            revert SessionNotActive(sessionId, s.status);
        }
        if (msg.sender != s.gateway && msg.sender != s.provider) {
            revert UnauthorizedSubmitter(msg.sender);
        }
        if (cumulativeBillable > s.maxBudget) {
            revert SettlementExceedsBudget(cumulativeBillable, s.maxBudget);
        }
        if (finalSequence > 0 && finalReceiptHash == bytes32(0)) {
            revert InvalidFinalReceiptHash();
        }

        uint64 submittedAt = uint64(block.timestamp);
        uint64 deadline = submittedAt + s.disputeWindow;

        _checkpoints[sessionId] = SettlementCheckpoint({
            submitter: msg.sender,
            cumulativeBillable: cumulativeBillable,
            finalSequence: finalSequence,
            merkleRoot: merkleRoot,
            finalReceiptHash: finalReceiptHash,
            submittedAt: submittedAt,
            challengeDeadline: deadline,
            finalized: false
        });
        s.status = SessionStatus.Settling;

        emit SettlementSubmitted(
            sessionId,
            msg.sender,
            cumulativeBillable,
            finalSequence,
            merkleRoot,
            finalReceiptHash,
            deadline
        );
    }

    /// @notice Challenges a pending settlement checkpoint before the dispute deadline.
    /// @dev Freezes the escrowed funds until `resolveDispute` is called by `arbiter`.
    function challengeSettlement(
        bytes32 sessionId,
        DisputeReason reason,
        bytes32 evidenceHash
    ) external payable override {
        SessionState storage s = _sessions[sessionId];
        if (s.status == SessionStatus.None) {
            revert SessionNotFound(sessionId);
        }
        if (s.status != SessionStatus.Settling) {
            revert SessionNotSettling(sessionId, s.status);
        }
        SettlementCheckpoint storage cp = _checkpoints[sessionId];
        if (block.timestamp > cp.challengeDeadline) {
            revert ChallengeWindowClosed(cp.challengeDeadline, block.timestamp);
        }
        if (reason == DisputeReason.None) {
            revert InvalidDisputeReason();
        }
        if (evidenceHash == bytes32(0)) {
            revert InvalidEvidenceHash();
        }
        if (msg.value < CHALLENGE_BOND) {
            revert InsufficientChallengeBond(CHALLENGE_BOND, msg.value);
        }

        _disputes[sessionId] = DisputeRecord({
            challenger: msg.sender,
            bond: msg.value,
            reason: reason,
            evidenceHash: evidenceHash,
            challengedAt: uint64(block.timestamp),
            resolved: false,
            upheld: false
        });
        s.status = SessionStatus.Disputed;

        emit SettlementChallenged(sessionId, msg.sender, reason, evidenceHash, msg.value);
    }

    /// @notice Resolves a disputed session and distributes escrowed funds and the challenge bond.
    /// @param upholdChallenge True if the fraud proof succeeded; returns bond to challenger.
    ///                        False if the challenge failed; awards bond to checkpoint submitter.
    function resolveDispute(
        bytes32 sessionId,
        bool upholdChallenge,
        uint256 finalBillable
    ) external override {
        if (msg.sender != arbiter) {
            revert UnauthorizedArbiter(msg.sender);
        }
        SessionState storage s = _sessions[sessionId];
        if (s.status == SessionStatus.None) {
            revert SessionNotFound(sessionId);
        }
        if (s.status != SessionStatus.Disputed) {
            revert SessionNotDisputed(sessionId, s.status);
        }
        if (finalBillable > s.maxBudget) {
            revert SettlementExceedsBudget(finalBillable, s.maxBudget);
        }

        SettlementCheckpoint storage cp = _checkpoints[sessionId];
        DisputeRecord storage d = _disputes[sessionId];

        uint256 agentRefund = s.deposited - finalBillable;
        uint256 bondAmount = d.bond;
        address bondRecipient = upholdChallenge ? d.challenger : cp.submitter;

        cp.finalized = true;
        cp.cumulativeBillable = finalBillable;
        d.resolved = true;
        d.upheld = upholdChallenge;
        d.bond = 0;

        s.settledAmount = finalBillable;
        s.deposited = 0;
        s.status = SessionStatus.Closed;

        emit DisputeResolved(
            sessionId,
            upholdChallenge,
            finalBillable,
            agentRefund,
            bondRecipient,
            bondAmount
        );
        _safeTransferETH(s.provider, finalBillable);
        _safeTransferETH(s.agent, agentRefund);
        _safeTransferETH(bondRecipient, bondAmount);
    }

    /// @notice Permissionlessly finalizes an unchallenged settlement after the dispute window elapses.
    function finalizeSettlement(bytes32 sessionId) external override {
        SessionState storage s = _sessions[sessionId];
        if (s.status == SessionStatus.None) {
            revert SessionNotFound(sessionId);
        }
        if (s.status != SessionStatus.Settling) {
            revert SessionNotSettling(sessionId, s.status);
        }

        SettlementCheckpoint storage cp = _checkpoints[sessionId];
        if (cp.finalized) {
            revert SettlementAlreadyFinalized(sessionId);
        }
        if (block.timestamp <= cp.challengeDeadline) {
            revert ChallengeWindowActive(cp.challengeDeadline, block.timestamp);
        }

        uint256 providerPayout = cp.cumulativeBillable;
        uint256 agentRefund = s.deposited - providerPayout;

        cp.finalized = true;
        s.settledAmount = providerPayout;
        s.deposited = 0;
        s.status = SessionStatus.Closed;

        emit SettlementFinalized(sessionId, s.provider, s.agent, providerPayout, agentRefund);
        _safeTransferETH(s.provider, providerPayout);
        _safeTransferETH(s.agent, agentRefund);
    }

    /// @notice Verifies a SHA-256 Merkle inclusion proof against a session's submitted checkpoint root.
    /// @dev Matches `vuap_settlement_client::merkle::ReceiptMerkleTree`.
    function verifyReceiptInclusion(
        bytes32 sessionId,
        bytes32 receiptHash,
        bytes32[] calldata siblings,
        bool[] calldata siblingIsLeft
    ) external view override returns (bool) {
        if (siblings.length != siblingIsLeft.length) return false;
        bytes32 expectedRoot = _checkpoints[sessionId].merkleRoot;
        if (expectedRoot == bytes32(0)) return false;

        bytes32 computed = sha256(abi.encodePacked(TAG_MERKLE_LEAF, receiptHash));
        for (uint256 i = 0; i < siblings.length; i++) {
            if (siblingIsLeft[i]) {
                computed = sha256(abi.encodePacked(TAG_MERKLE_NODE, siblings[i], computed));
            } else {
                computed = sha256(abi.encodePacked(TAG_MERKLE_NODE, computed, siblings[i]));
            }
        }
        return computed == expectedRoot;
    }

    function getSession(bytes32 sessionId) external view override returns (SessionState memory) {
        return _sessions[sessionId];
    }

    function getCheckpoint(bytes32 sessionId) external view override returns (SettlementCheckpoint memory) {
        return _checkpoints[sessionId];
    }

    function getDispute(bytes32 sessionId) external view override returns (DisputeRecord memory) {
        return _disputes[sessionId];
    }

    function computeSessionCommitment(SessionConfig calldata config) external pure override returns (bytes32) {
        return sha256(
            abi.encodePacked(
                "VUAP:SESSION_COMMITMENT:v1",
                config.sessionId,
                config.agent,
                config.gateway,
                config.provider,
                config.maxBudget,
                config.expiry,
                config.disputeWindow,
                config.pricingPolicyHash,
                config.meterMeasurement,
                config.meterPublicKey
            )
        );
    }

    function _safeTransferETH(address to, uint256 amount) internal {
        if (amount == 0) return;
        (bool ok, ) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }
}