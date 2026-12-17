// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IVuapSettlement} from "./interfaces/IVuapSettlement.sol";

/// @title VuapSettlement
/// @notice Escrow, session registry, and optimistic settlement contract for VUAP.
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
    error SessionNotExpired(bytes32 sessionId, uint64 expiry, uint256 currentTime);
    error UnauthorizedSubmitter(address caller);
    error SettlementExceedsBudget(uint256 attempted, uint256 maxBudget);
    error InvalidFinalReceiptHash();
    error ChallengeWindowActive(uint64 deadline, uint256 currentTime);
    error SettlementAlreadyFinalized(bytes32 sessionId);
    error TransferFailed();

    uint64 public constant MIN_DISPUTE_WINDOW = 60;
    uint64 public constant MAX_DISPUTE_WINDOW = 30 days;

    mapping(bytes32 => SessionState) internal _sessions;
    mapping(bytes32 => SettlementCheckpoint) internal _checkpoints;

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

        _safeTransferETH(s.agent, refundAmount);

        emit SessionExpiredRefunded(sessionId, s.agent, refundAmount);
    }

    /// @notice Submits an optimistic settlement checkpoint to start the challenge window.
    /// @dev Callable only by the authorized gateway or provider for the session.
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

    /// @notice Permissionlessly finalizes an unchallenged settlement after the dispute window elapses.
    /// @dev Pays `cumulativeBillable` to the provider and refunds the remaining escrow to the agent.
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

        _safeTransferETH(s.provider, providerPayout);
        _safeTransferETH(s.agent, agentRefund);

        emit SettlementFinalized(sessionId, s.provider, s.agent, providerPayout, agentRefund);
    }

    /// @notice Returns full stored state for `sessionId`.
    function getSession(bytes32 sessionId) external view override returns (SessionState memory) {
        return _sessions[sessionId];
    }

    /// @notice Returns the settlement checkpoint for `sessionId`.
    function getCheckpoint(bytes32 sessionId) external view override returns (SettlementCheckpoint memory) {
        return _checkpoints[sessionId];
    }

    /// @notice Computes the canonical SHA-256 commitment matching Rust `SessionParameters`.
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