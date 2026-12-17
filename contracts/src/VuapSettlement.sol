// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IVuapSettlement} from "./interfaces/IVuapSettlement.sol";

/// @title VuapSettlement
/// @notice Escrow and session registry for the Verifiable Usage Accounting Protocol (VUAP).
/// @dev Commit 1 covers session deposit escrow, parameter commitments, and expired refund paths.
contract VuapSettlement is IVuapSettlement {
    error SessionAlreadyExists(bytes32 sessionId);
    error SessionNotFound(bytes32 sessionId);
    error InvalidBudget();
    error InvalidAddresses();
    error InvalidExpiry();
    error InvalidDisputeWindow();
    error DepositMismatch(uint256 expected, uint256 actual);
    error SessionNotActive(bytes32 sessionId, SessionStatus current);
    error SessionNotExpired(bytes32 sessionId, uint64 expiry, uint256 currentTime);
    error TransferFailed();

    uint64 public constant MIN_DISPUTE_WINDOW = 60;
    uint64 public constant MAX_DISPUTE_WINDOW = 30 days;

    mapping(bytes32 => SessionState) internal _sessions;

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

    /// @notice Returns full stored state for `sessionId`.
    function getSession(bytes32 sessionId) external view override returns (SessionState memory) {
        return _sessions[sessionId];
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