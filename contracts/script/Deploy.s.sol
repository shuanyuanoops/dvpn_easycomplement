// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {DVPNVoucherTreasury} from "../src/DVPNVoucherTreasury.sol";

interface VmScript {
    function envUint(string calldata name) external view returns (uint256);
    function envAddress(string calldata name) external view returns (address);
    function envOr(string calldata name, address defaultValue) external view returns (address);
    function envOr(string calldata name, uint256 defaultValue) external view returns (uint256);
    function addr(uint256 privateKey) external pure returns (address);
    function startBroadcast(uint256 privateKey) external;
    function stopBroadcast() external;
}

/// @notice Minimal Foundry deployment script for both local Anvil and Base Sepolia.
/// @dev Env vars:
///      - DEPLOYER_PRIVATE_KEY (required)
///      - TREASURY_ADMIN       (required on public networks; optional on Anvil 31337)
///      - TREASURY_VVA         (required on public networks; optional on Anvil 31337)
///      - SETTLEMENT_GRACE_SEC (optional, defaults to 300 seconds)
contract Deploy {
    VmScript internal constant vm =
        VmScript(address(uint160(uint256(keccak256("hevm cheat code")))));

    function run() external returns (DVPNVoucherTreasury treasury) {
        uint256 deployerKey = vm.envUint("DEPLOYER_PRIVATE_KEY");
        address deployer = vm.addr(deployerKey);

        address adminAddr;
        address vvaAddr;
        if (block.chainid == 31337) {
            adminAddr = vm.envOr("TREASURY_ADMIN", deployer);
            vvaAddr = vm.envOr("TREASURY_VVA", deployer);
        } else {
            // Public/testnet deployments MUST explicitly separate Admin and VVA roles.
            adminAddr = vm.envAddress("TREASURY_ADMIN");
            vvaAddr = vm.envAddress("TREASURY_VVA");
            require(adminAddr != address(0) && vvaAddr != address(0), "admin and vva required");
            require(adminAddr != vvaAddr, "admin and vva must be distinct on non-local chains");
        }

        uint256 graceRaw = vm.envOr("SETTLEMENT_GRACE_SEC", uint256(300));
        require(graceRaw <= type(uint64).max, "grace overflow");

        vm.startBroadcast(deployerKey);
        treasury = new DVPNVoucherTreasury(adminAddr, vvaAddr, uint64(graceRaw));
        vm.stopBroadcast();
    }
}
