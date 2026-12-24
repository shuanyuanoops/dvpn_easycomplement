// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {DVPNRelayMarket as Market} from "../src/DVPNRelayMarket.sol";
import {TestBase} from "./TestBase.sol";

/// @dev Independent bounded model. Unexpected reverts must be observable
/// even with Foundry's fail_on_revert=false.
contract MarketHandler is TestBase {
    Market private immutable market;
    address private immutable admin;
    bytes32[] private nodes;
    mapping(bytes32 => address) private owners;
    mapping(bytes32 => bytes32) private keys;
    mapping(bytes32 => uint64) private nonces;
    mapping(bytes32 => uint8) private statuses;
    bool private failed;

    constructor(Market m) {
        market = m;
        admin = m.admin();
        register(0);
    }

    function register(uint256 seed) public {
        bytes32 n = bytes32(1 + seed % 8);
        if (owners[n] != address(0)) return;
        address op = address(uint160(100 + seed % 4));
        bytes32 key = bytes32(uint256(n) + 100);
        vm.prank(op);
        try market.registerRelay(n, key, bytes32(uint256(1)), 1, 2000, 1, 5000) {
            nodes.push(n);
            keys[n] = key;
            owners[n] = op;
            statuses[n] = 1;
        } catch {
            failed = true;
        }
    }

    function advance(uint256 seed, uint8 action) external {
        bytes32 n = nodes[seed % nodes.length];
        if (statuses[n] == 4) return;
        if (action % 4 == 0) {
            bytes32 key = keccak256(abi.encode(n, keys[n]));
            vm.prank(owners[n]);
            try market.rotateX25519Key(n, key) {
                if (market.x25519ToNodePub(keys[n]) != 0) failed = true;
                keys[n] = key;
            } catch {
                failed = true;
            }
        } else if (action % 4 == 1) {
            vm.prank(owners[n]);
            try market.updateQuote(n, 2, 4, 5000, type(uint64).max, nonces[n] + 1, n) {
                nonces[n]++;
            } catch {
                failed = true;
            }
        } else if (action % 4 == 2) {
            uint8 next = uint8(seed % 3 + 1);
            vm.prank(admin);
            try market.setRelayStatus(n, next, n) {
                statuses[n] = next;
            } catch {
                failed = true;
            }
        } else {
            vm.prank(owners[n]);
            try market.deregisterRelay(n) {
                statuses[n] = 4;
            } catch {
                failed = true;
            }
        }
    }

    function unauthorized(uint256 seed, uint8 action) external {
        bytes32 n = nodes[seed % nodes.length];
        bytes32 beforeHash = keccak256(abi.encode(market.getRelay(n)));
        bytes memory callData;
        if (action % 4 == 0) callData = abi.encodeCall(Market.deregisterRelay, (n));
        else if (action % 4 == 1) callData = abi.encodeCall(Market.setRelayStatus, (n, 3, n));
        else if (action % 4 == 2) callData = abi.encodeCall(Market.rotateX25519Key, (n, n));
        else callData = abi.encodeCall(Market.updateQuote, (n, 1, 1, 1, type(uint64).max, nonces[n] + 1, n));
        (bool ok,) = address(market).call(callData);
        if (ok || beforeHash != keccak256(abi.encode(market.getRelay(n)))) failed = true;
    }

    function check() external view {
        assertFalse(failed, "unexpected transition");
        assertEq(market.relayCount(), nodes.length, "history length");
        uint256 active;
        for (uint256 i; i < nodes.length; ++i) {
            bytes32 n = nodes[i];
            Market.RelayRecord memory r = market.getRelay(n);
            assertEq(market.relayKeyAt(i), n, "order");
            assertEq(r.nodePub, n, "identity");
            assertEq(r.operator, owners[n], "owner");
            assertEq(r.quoteNonce, nonces[n], "nonce");
            assertEq(r.status, statuses[n], "status");
            assertEq(r.x25519Pub, keys[n], "key");
            if (statuses[n] == 4) {
                assertFalse(r.online, "retired");
                assertEq(market.x25519ToNodePub(keys[n]), 0, "released");
            } else {
                ++active;
                assertEq(market.x25519ToNodePub(keys[n]), n, "inverse");
            }
        }
        assertEq(market.activeRelayCount(), active, "live records");
    }
}

contract RelayMarketInvariantTest is TestBase {
    MarketHandler private handler;

    function setUp() public {
        handler = new MarketHandler(new Market(address(this), 1000));
        targetContract(address(handler));
    }

    function invariant_RegistryMatchesModel() external view {
        handler.check();
    }
}
