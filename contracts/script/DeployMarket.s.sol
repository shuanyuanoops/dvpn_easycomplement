// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {DVPNRelayMarket} from "../src/DVPNRelayMarket.sol";

interface MarketVm {
    function envUint(string calldata name) external view returns (uint256);
    function envOr(string calldata name, address fallbackValue) external view returns (address);
    function envOr(string calldata name, uint256 fallbackValue) external view returns (uint256);
    function addr(uint256 key) external pure returns (address);
    function startBroadcast(uint256 key) external;
    function stopBroadcast() external;
}

/// @notice On public testnets MARKET_ADMIN must be separate from the deployer.
contract DeployMarket {
    MarketVm private constant vm = MarketVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function run() external returns (DVPNRelayMarket market) {
        uint256 key = vm.envUint("DEPLOYER_PRIVATE_KEY");
        address deployer = vm.addr(key);
        address admin = vm.envOr("MARKET_ADMIN", block.chainid == 31337 ? deployer : address(0));
        uint256 stake = vm.envOr("MARKET_MIN_STAKE", uint256(1000));
        validateConfig(block.chainid, deployer, admin, stake);
        vm.startBroadcast(key);
        market = new DVPNRelayMarket(admin, uint64(stake));
        vm.stopBroadcast();
    }

    function validateConfig(uint256 chainId, address deployer, address admin, uint256 stake) public pure {
        require(chainId == 31337 || chainId == 84532, "unsupported chain");
        require(admin != address(0), "admin required");
        require(chainId == 31337 || admin != deployer, "separate admin required");
        require(stake <= type(uint64).max, "minimum stake overflow");
    }
}
