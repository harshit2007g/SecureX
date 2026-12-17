// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {VuapSettlement} from "../src/VuapSettlement.sol";
import {IVuapSettlement} from "../src/interfaces/IVuapSettlement.sol";

interface Vm {
    function warp(uint256 newTimestamp) external;
    function deal(address who, uint256 newBalance) external;
    function prank(address msgSender) external;
    function expectRevert(bytes calldata revertData) external;
}

contract VuapSettlementTest {
    Vm constant vm =
        Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    VuapSettlement internal settlement;
    address internal agent = address(0xA11CE);
    address internal gateway = address(0x6A7E);
    address internal provider = address(0x9807);
    address internal attacker = address(0xBAD);

    function setUp() public {
        settlement = new VuapSettlement();
    }

    function _sampleConfig(
        bytes32 sessionId
    ) internal view returns (IVuapSettlement.SessionConfig memory) {
        return
            IVuapSettlement.SessionConfig({
                sessionId: sessionId,
                agent: agent,
                gateway: gateway,
                provider: provider,
                maxBudget: 1 ether,
                expiry: uint64(block.timestamp + 3600),
                disputeWindow: 300,
                pricingPolicyHash: sha256("policy"),
                meterMeasurement: sha256("mrtd"),
                meterPublicKey: sha256("meter_pk")
            });
    }

    function testOpenSessionEscrowsExactBudget() public {
        bytes32 sid = sha256("session-1");
        IVuapSettlement.SessionConfig memory cfg = _sampleConfig(sid);

        settlement.openSession{value: 1 ether}(cfg);

        IVuapSettlement.SessionState memory s = settlement.getSession(sid);
        require(s.status == IVuapSettlement.SessionStatus.Active, "not active");
        require(s.deposited == 1 ether, "wrong deposit");
        require(
            s.agent == agent && s.provider == provider && s.gateway == gateway,
            "wrong parties"
        );
        require(
            address(settlement).balance == 1 ether,
            "wrong contract balance"
        );
    }

    function testDuplicateSessionReverts() public {
        bytes32 sid = sha256("session-dup");
        IVuapSettlement.SessionConfig memory cfg = _sampleConfig(sid);

        settlement.openSession{value: 1 ether}(cfg);

        vm.expectRevert(
            abi.encodeWithSelector(
                VuapSettlement.SessionAlreadyExists.selector,
                sid
            )
        );
        settlement.openSession{value: 1 ether}(cfg);
    }

    function testRefundExpiredSessionReturnsFullEscrow() public {
        bytes32 sid = sha256("session-expire");
        IVuapSettlement.SessionConfig memory cfg = _sampleConfig(sid);
        settlement.openSession{value: 1 ether}(cfg);

        uint256 beforeBal = agent.balance;
        vm.warp(cfg.expiry + 1);
        settlement.refundExpiredSession(sid);

        require(agent.balance == beforeBal + 1 ether, "agent not refunded");
        require(
            settlement.getSession(sid).status ==
                IVuapSettlement.SessionStatus.Closed,
            "not closed"
        );
    }

    function testCommitmentDeterministic() public view {
        bytes32 sid = sha256("session-commit");
        IVuapSettlement.SessionConfig memory cfg = _sampleConfig(sid);
        bytes32 c1 = settlement.computeSessionCommitment(cfg);
        bytes32 c2 = settlement.computeSessionCommitment(cfg);
        require(c1 == c2 && c1 != bytes32(0), "invalid commitment");
    }

    function testOptimisticSettlementSubmitsAndFinalizesAfterWindow() public {
        bytes32 sid = sha256("session-opt-1");
        IVuapSettlement.SessionConfig memory cfg = _sampleConfig(sid);
        settlement.openSession{value: 1 ether}(cfg);

        bytes32 root = sha256("merkle-root");
        bytes32 finalHash = sha256("receipt-5");

        vm.prank(gateway);
        settlement.submitSettlement(sid, 0.6 ether, 5, root, finalHash);

        IVuapSettlement.SettlementCheckpoint memory cp = settlement
            .getCheckpoint(sid);
        require(
            settlement.getSession(sid).status ==
                IVuapSettlement.SessionStatus.Settling,
            "not settling"
        );
        require(cp.cumulativeBillable == 0.6 ether, "wrong billable");

        // Cannot finalize before challenge window elapses
        vm.expectRevert(
            abi.encodeWithSelector(
                VuapSettlement.ChallengeWindowActive.selector,
                cp.challengeDeadline,
                block.timestamp
            )
        );
        settlement.finalizeSettlement(sid);

        uint256 providerBefore = provider.balance;
        uint256 agentBefore = agent.balance;

        // Permissionlessly finalize after deadline
        vm.warp(cp.challengeDeadline + 1);
        vm.prank(attacker);
        settlement.finalizeSettlement(sid);

        require(
            provider.balance == providerBefore + 0.6 ether,
            "wrong provider payout"
        );
        require(agent.balance == agentBefore + 0.4 ether, "wrong agent refund");
        require(
            settlement.getSession(sid).status ==
                IVuapSettlement.SessionStatus.Closed,
            "not closed"
        );
        require(
            settlement.getCheckpoint(sid).finalized,
            "not marked finalized"
        );
    }
    function testUnauthorizedSubmitterAndOverBudgetRevert() public {
        bytes32 sid = sha256("session-opt-auth");
        IVuapSettlement.SessionConfig memory cfg = _sampleConfig(sid);
        settlement.openSession{value: 1 ether}(cfg);

        bytes32 root = sha256("r");
        bytes32 finalHash = sha256("h");

        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(
                VuapSettlement.UnauthorizedSubmitter.selector,
                attacker
            )
        );
        settlement.submitSettlement(sid, 0.5 ether, 2, root, finalHash);

        vm.prank(provider);
        vm.expectRevert(
            abi.encodeWithSelector(
                VuapSettlement.SettlementExceedsBudget.selector,
                1.1 ether,
                1 ether
            )
        );
        settlement.submitSettlement(sid, 1.1 ether, 2, root, finalHash);
    }

    function testCannotDoubleFinalizeOrRefundSettlingSession() public {
        bytes32 sid = sha256("session-opt-double");
        IVuapSettlement.SessionConfig memory cfg = _sampleConfig(sid);
        settlement.openSession{value: 1 ether}(cfg);

        bytes32 root = sha256("r");
        bytes32 finalHash = sha256("h");

        vm.prank(provider);
        settlement.submitSettlement(sid, 0.3 ether, 3, root, finalHash);

        // Refund blocked once settlement is submitted
        vm.warp(cfg.expiry + 1);
        vm.expectRevert(
            abi.encodeWithSelector(
                VuapSettlement.SessionNotActive.selector,
                sid,
                IVuapSettlement.SessionStatus.Settling
            )
        );
        settlement.refundExpiredSession(sid);

        settlement.finalizeSettlement(sid);

        vm.expectRevert(
            abi.encodeWithSelector(
                VuapSettlement.SessionNotSettling.selector,
                sid,
                IVuapSettlement.SessionStatus.Closed
            )
        );
        settlement.finalizeSettlement(sid);
    }
}
