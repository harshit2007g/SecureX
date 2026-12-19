// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {VuapSettlement} from "../src/VuapSettlement.sol";
import {IVuapSettlement} from "../src/interfaces/IVuapSettlement.sol";

interface VmFuzz {
    function warp(uint256 newTimestamp) external;
    function deal(address who, uint256 newBalance) external;
    function prank(address msgSender) external;
    function assume(bool condition) external;
}

contract VuapSettlementFuzzTest {
    VmFuzz constant vm = VmFuzz(address(uint160(uint256(keccak256("hevm cheat code")))));

    VuapSettlement internal settlement;
    address internal arbiter = address(0xA4B1);
    address internal agent = address(0xA11CE);
    address internal gateway = address(0x6A7E);
    address internal provider = address(0x9807);
    address internal challenger = address(0xC4A1);

    function setUp() public {
        settlement = new VuapSettlement(arbiter);
    }

    function _config(
        bytes32 sid,
        uint256 maxBudget,
        uint64 expiryOffset,
        uint64 disputeWindow
    ) internal view returns (IVuapSettlement.SessionConfig memory) {
        return IVuapSettlement.SessionConfig({
            sessionId: sid,
            agent: agent,
            gateway: gateway,
            provider: provider,
            maxBudget: maxBudget,
            expiry: uint64(block.timestamp) + expiryOffset,
            disputeWindow: disputeWindow,
            pricingPolicyHash: sha256("policy"),
            meterMeasurement: sha256("mrtd"),
            meterPublicKey: sha256("meter_pk")
        });
    }

    /// @notice Proves payout + refund always equals deposited escrow and contract holds zero leftover funds.
    function testFuzzOptimisticSettlementConservesEscrow(
        uint96 rawBudget,
        uint96 rawBillable,
        uint32 rawWindow,
        bytes32 sid
    ) public {
        uint256 budget = uint256(rawBudget);
        vm.assume(budget > 0);
        uint256 billable = uint256(rawBillable) % (budget + 1);
        uint64 window = uint64(
            settlement.MIN_DISPUTE_WINDOW()
                + (uint256(rawWindow) % (settlement.MAX_DISPUTE_WINDOW() - settlement.MIN_DISPUTE_WINDOW() + 1))
        );

        IVuapSettlement.SessionConfig memory cfg = _config(sid, budget, window + 60, window);
        vm.deal(address(this), budget);
        settlement.openSession{value: budget}(cfg);

        bytes32 root = sha256("root");
        bytes32 finalHash = sha256(abi.encodePacked(sid, billable));
        vm.prank(gateway);
        settlement.submitSettlement(sid, billable, 1, root, finalHash);

        IVuapSettlement.SettlementCheckpoint memory cp = settlement.getCheckpoint(sid);
        uint256 providerBefore = provider.balance;
        uint256 agentBefore = agent.balance;

        vm.warp(uint256(cp.challengeDeadline) + 1);
        settlement.finalizeSettlement(sid);

        uint256 providerDelta = provider.balance - providerBefore;
        uint256 agentDelta = agent.balance - agentBefore;

        require(providerDelta == billable, "provider payout mismatch");
        require(agentDelta == budget - billable, "agent refund mismatch");
        require(providerDelta + agentDelta == budget, "escrow conservation violated");
        require(address(settlement).balance == 0, "residual balance trapped in contract");
        require(settlement.getSession(sid).status == IVuapSettlement.SessionStatus.Closed, "session not closed");
    }

    /// @notice Proves dispute resolution conserves both session escrow and challenge bond with zero leakage.
   /// @notice Proves dispute resolution conserves both session escrow and challenge bond with zero leakage.
    function testFuzzDisputeResolutionConservesEscrowAndBond(
        uint96 rawBudget,
        uint96 rawClaimed,
        uint96 rawFinal,
        uint256 rawExtraBond,
        bool uphold,
        bytes32 sid
    ) public {
        uint256 budget = uint256(rawBudget);
        vm.assume(budget > 0);
        uint256 finalBillable = uint256(rawFinal) % (budget + 1);
        uint256 bond = settlement.CHALLENGE_BOND() + (rawExtraBond % 1 ether);

        {
            uint256 claimed = uint256(rawClaimed) % (budget + 1);
            IVuapSettlement.SessionConfig memory cfg = _config(sid, budget, 3600, 300);
            vm.deal(address(this), budget);
            settlement.openSession{value: budget}(cfg);

            bytes32 root = sha256("root");
            bytes32 finalHash = sha256("final");
            vm.prank(provider);
            settlement.submitSettlement(sid, claimed, 2, root, finalHash);
        }

        vm.deal(challenger, bond);
        uint256 challengerBefore = challenger.balance;
        uint256 providerBefore = provider.balance;
        uint256 agentBefore = agent.balance;

        {
            bytes32 evidence = sha256("evidence");
            vm.prank(challenger);
            settlement.challengeSettlement{value: bond}(
                sid,
                IVuapSettlement.DisputeReason.InflatedClaim,
                evidence
            );
        }

        vm.prank(arbiter);
        settlement.resolveDispute(sid, uphold, finalBillable);

        if (uphold) {
            require(provider.balance - providerBefore == finalBillable, "upheld: wrong provider payout");
            require(challenger.balance == challengerBefore, "upheld: challenger did not get full bond back");
        } else {
            require(provider.balance - providerBefore == finalBillable + bond, "rejected: submitter did not get payout + bond");
            require(challenger.balance == challengerBefore - bond, "rejected: challenger bond not slashed");
        }

        require(agent.balance - agentBefore == budget - finalBillable, "wrong agent refund");
        require(address(settlement).balance == 0, "residual balance trapped after dispute");
    }
}