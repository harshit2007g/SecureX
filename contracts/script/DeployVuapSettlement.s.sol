// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {VuapSettlement} from "../src/VuapSettlement.sol";

interface Vm {
    function envAddress(string calldata name) external returns (address);
    function startBroadcast() external;
    function stopBroadcast() external;
}

contract DeployVuapSettlement {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function run() external returns (VuapSettlement deployed) {
        address arbiter = vm.envAddress("VUAP_ARBITER_ADDRESS");
        vm.startBroadcast();
        deployed = new VuapSettlement(arbiter);
        vm.stopBroadcast();
    }
}