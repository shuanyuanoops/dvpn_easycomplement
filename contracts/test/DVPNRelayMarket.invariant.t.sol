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
    mapping(bytes32 => bytes32) private currentOwnerOfKey;
    mapping(bytes32 => bool) private online;
    bool private paused;
    uint64 private minimum;
    bool private failed;

    constructor(Market m) {
        market = m;
        admin = m.admin();
        minimum = m.minStake();
        register(0);
    }

    // Nine keys for eight identities. Registration and rotation share this
    // small space so a retired node's key can have a different live owner.
    function freeKey(uint256 seed) private view returns (bytes32) {
        for (uint256 i; i < 9; ++i) {
            bytes32 key = bytes32(101 + (seed % 9 + i) % 9);
            if (currentOwnerOfKey[key] == 0) return key;
        }
        revert("model exhausted");
    }

    function policy(bool pause, uint64 stake) external {
        vm.startPrank(admin);
        try market.setPaused(pause) {
            paused = pause;
        } catch {
            failed = true;
        }
        uint64 floor = stake % 4001;
        try market.setMinStake(floor) {
            minimum = floor;
        } catch {
            failed = true;
        }
        vm.stopPrank();
    }

    function register(uint256 seed) public {
        bytes32 n = bytes32(1 + seed % 8);
        if (owners[n] != address(0)) return;
        address op = address(uint160(100 + seed % 4));
        bytes32 key = freeKey(seed / 8);
        vm.prank(op);
        try market.registerRelay(n, key, bytes32(uint256(1)), 1, 2000, 1, 5000) {
            if (paused || minimum > 2000) failed = true;
            nodes.push(n);
            currentOwnerOfKey[key] = n;
            keys[n] = key;
            owners[n] = op;
            statuses[n] = 1;
        } catch {
            if (!paused && minimum <= 2000) failed = true;
        }
    }

    function advance(uint256 seed, uint8 action) external {
        bytes32 n = nodes[seed % nodes.length];
        if (statuses[n] == 4) return;
        if (action % 5 == 0) {
            bytes32 key = freeKey(seed);
            vm.prank(owners[n]);
            try market.rotateX25519Key(n, key) {
                if (paused) failed = true;
                delete currentOwnerOfKey[keys[n]];
                currentOwnerOfKey[key] = n;
                keys[n] = key;
            } catch {
                if (!paused) failed = true;
            }
        } else if (action % 5 == 1) {
            vm.prank(owners[n]);
            try market.updateQuote(n, 2, 4, 5000, type(uint64).max, nonces[n] + 1, n) {
                if (paused) failed = true;
                nonces[n]++;
            } catch {
                if (!paused) failed = true;
            }
        } else if (action % 5 == 2) {
            uint8 next = uint8(seed % 3 + 1);
            vm.prank(admin);
            try market.setRelayStatus(n, next, n) {
                statuses[n] = next;
            } catch {
                failed = true;
            }
        } else if (action % 5 == 3) {
            bool value = !online[n];
            bool blocked = value && (paused || statuses[n] == 3);
            vm.prank(owners[n]);
            try market.setRelayOnline(n, value) {
                if (blocked) failed = true;
                online[n] = value;
            } catch {
                if (!blocked) failed = true;
            }
        } else {
            vm.prank(owners[n]);
            try market.deregisterRelay(n) {
                statuses[n] = 4;
                online[n] = false;
                delete currentOwnerOfKey[keys[n]];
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
        assertEq(market.paused(), paused, "pause");
        assertEq(market.minStake(), minimum, "minimum stake");
        for (uint256 k = 101; k <= 109; ++k) {
            bytes32 key = bytes32(k);
            assertEq(market.x25519ToNodePub(key), currentOwnerOfKey[key], "current owner");
        }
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
            assertEq(r.online, online[n], "online");
            if (statuses[n] == 4) {
                assertFalse(r.online, "retired");
                assertTrue(currentOwnerOfKey[keys[n]] != n, "retired owner");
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

    function testReleasedKeyReusedInModel() external {
        handler.advance(0, 4);
        handler.register(1);
        handler.check();
        handler.policy(true, 3000);
        handler.register(2);
        handler.policy(false, 3000);
        handler.register(2);
        handler.check();
    }

    function invariant_RegistryMatchesModel() external view {
        handler.check();
    }
}
