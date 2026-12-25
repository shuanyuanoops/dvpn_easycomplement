// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {DVPNRelayMarket as Market} from "../src/DVPNRelayMarket.sol";
import {DeployMarket} from "../script/DeployMarket.s.sol";
import {TestBase} from "./TestBase.sol";

contract RelayMarketTest is TestBase {
    Market private m;
    address private constant OP = address(1111);
    address private constant OTHER = address(1112);
    bytes32 private constant N = keccak256("node");
    bytes32 private constant X = keccak256("transport");
    bytes32 private constant Y = keccak256("other transport");
    bytes32 private constant A = keccak256("AS1");
    bytes32 private constant H = keccak256("commitment");
    uint64 private constant LIMIT = type(uint32).max;

    function setUp() public {
        vm.warp(100);
        m = new Market(address(this), 1000);
        vm.prank(OP);
        m.registerRelay(N, X, A, 1, 2000, 1, 5000);
    }

    function testDeploymentRules() public {
        vm.expectRevert(Market.InvalidIdentity.selector);
        new Market(address(0), 0);
        DeployMarket script = new DeployMarket();
        script.validateConfig(31337, OP, OP, 1000);
        script.validateConfig(84532, OP, OTHER, type(uint64).max);
        vm.expectRevert(bytes("unsupported chain"));
        script.validateConfig(1, OP, OTHER, 1000);
        vm.expectRevert(bytes("unsupported chain"));
        script.validateConfig(99999, OP, OTHER, 1000);
        vm.expectRevert(bytes("admin required"));
        script.validateConfig(84532, OP, address(0), 0);
        vm.expectRevert(bytes("separate admin required"));
        script.validateConfig(84532, OP, OP, 0);
        vm.expectRevert(bytes("minimum stake overflow"));
        script.validateConfig(31337, OP, OP, uint256(1) << 64);
    }

    function testRegistrationAndPagination() public {
        Market.RelayRecord memory r = m.getRelay(N);
        assertEq(r.operator, OP, "operator");
        assertEq(r.registeredAt, 100, "registration time");
        assertEq(r.status, 1, "normal");
        assertFalse(r.online, "offline");
        assertEq(r.quoteNonce, 0, "unquoted");
        assertEq(r.asIdHash, A, "AS");
        assertEq(m.x25519ToNodePub(X), N, "index");
        vm.expectRevert(Market.NodeAlreadyRegistered.selector);
        m.registerRelay(N, Y, A, 0, 1000, 1, 1);
        vm.expectRevert(Market.TransportKeyInUse.selector);
        m.registerRelay(H, X, A, 0, 1000, 1, 1);
        m.registerRelay(H, Y, A, 0, 1000, LIMIT, 1);
        assertEq(m.relayCount(), 2, "count");
        assertEq(m.relayKeyAt(0), N, "first");
        assertEq(m.relayKeyAt(1), H, "second");
        vm.expectRevert(Market.InvalidIndex.selector);
        m.relayKeyAt(2);
        vm.prank(OP);
        vm.expectRevert(Market.TransportKeyInUse.selector);
        m.rotateX25519Key(N, Y);
        assertEq(m.x25519ToNodePub(X), N, "unchanged");
    }

    function testRegistrationGuards() public {
        vm.expectRevert(Market.InvalidIdentity.selector);
        m.registerRelay(0, Y, A, 0, 1000, 1, 1);
        vm.expectRevert(Market.InvalidIdentity.selector);
        m.registerRelay(H, 0, A, 0, 1000, 1, 1);
        vm.expectRevert(Market.InvalidIdentity.selector);
        m.registerRelay(H, Y, 0, 0, 1000, 1, 1);
        vm.expectRevert(Market.InvalidTier.selector);
        m.registerRelay(H, Y, A, 3, 1000, 1, 1);
        m.setMinStake(3000);
        vm.expectRevert(Market.InsufficientStake.selector);
        m.registerRelay(H, Y, A, 0, 2999, 1, 1);
        vm.expectRevert(Market.InvalidCapacity.selector);
        m.registerRelay(H, Y, A, 0, 3000, 0, 1);
        vm.expectRevert(Market.InvalidCapacity.selector);
        m.registerRelay(H, Y, A, 0, 3000, 1, 0);
        assertEq(m.getRelay(N).virtualStake, 2000, "historical stake");
    }

    function testFuzzMaxPathsBound(uint64 input) public {
        uint64 paths = uint64(bound(input, uint256(LIMIT) + 1, type(uint64).max));
        vm.expectRevert(Market.InvalidCapacity.selector);
        m.registerRelay(H, Y, A, 0, 1000, paths, 1);
        vm.prank(OP);
        vm.expectRevert(Market.InvalidCapacity.selector);
        m.updateQuote(N, 2, paths, 1, 101, 1, H);
    }

    function testQuoteBoundaryAndReplay() public {
        vm.startPrank(OP);
        vm.expectRevert(Market.InvalidQuote.selector);
        m.updateQuote(N, 1, 1, 1, 100, 1, H);
        vm.expectRevert(Market.InvalidQuote.selector);
        m.updateQuote(N, 0, 1, 1, 101, 1, H);
        vm.expectRevert(Market.InvalidQuote.selector);
        m.updateQuote(N, 1, 1, 1, 101, 1, 0);
        vm.expectRevert(Market.InvalidCapacity.selector);
        m.updateQuote(N, 1, 0, 1, 101, 1, H);
        vm.expectRevert(Market.InvalidCapacity.selector);
        m.updateQuote(N, 1, 1, 0, 101, 1, H);
        vm.expectRevert(Market.StaleNonce.selector);
        m.updateQuote(N, 1, 1, 1, 101, 0, H);
        vm.warp(123);
        vm.expectEmit(true, false, false, true);
        emit Market.RelayQuoteUpdated(N, 7, H, 5, 124);
        m.updateQuote(N, 5, LIMIT, 10, 124, 7, H);
        vm.warp(125);
        vm.expectRevert(Market.StaleNonce.selector);
        m.updateQuote(N, 1, 1, 1, 200, 7, A);
        vm.expectRevert(Market.StaleNonce.selector);
        m.updateQuote(N, 1, 1, 1, 200, 6, A);
        Market.RelayRecord memory r = m.getRelay(N);
        assertEq(r.quoteHash, H, "hash");
        assertEq(r.maxPaths, LIMIT, "paths");
        assertEq(r.pricePerByte, 5, "price");
        assertEq(r.updatedAt, 123, "timestamp");
        m.updateQuote(N, 2, 1, 1, 200, 8, A);
        vm.stopPrank();
    }

    function testSeparationOfRoles() public {
        vm.expectRevert(Market.UnauthorizedOperator.selector);
        m.updateQuote(N, 1, 1, 1, 110, 1, H);
        vm.startPrank(OTHER);
        vm.expectRevert(Market.UnauthorizedOperator.selector);
        m.setRelayOnline(N, true);
        vm.expectRevert(Market.UnauthorizedOperator.selector);
        m.rotateX25519Key(N, Y);
        vm.expectRevert(Market.UnauthorizedOperator.selector);
        m.deregisterRelay(N);
        vm.stopPrank();
        vm.startPrank(OP);
        vm.expectRevert(Market.UnauthorizedAdmin.selector);
        m.setMinStake(0);
        vm.expectRevert(Market.UnauthorizedAdmin.selector);
        m.setPaused(true);
        vm.expectRevert(Market.UnauthorizedAdmin.selector);
        m.setRelayStatus(N, 3, H);
        vm.stopPrank();
    }

    function testGovernanceAndPause() public {
        vm.expectRevert(Market.InvalidStatus.selector);
        m.setRelayStatus(N, 0, H);
        vm.expectRevert(Market.InvalidStatus.selector);
        m.setRelayStatus(N, 4, H);
        vm.expectEmit(true, false, false, true);
        emit Market.RelayStatusUpdated(N, 1, 2, H);
        m.setRelayStatus(N, 2, H);
        vm.prank(OP);
        m.setRelayOnline(N, true);
        m.setPaused(true);
        vm.startPrank(OP);
        vm.expectRevert(Market.Paused.selector);
        m.registerRelay(H, Y, A, 0, 1000, 1, 1);
        vm.expectRevert(Market.Paused.selector);
        m.updateQuote(N, 2, 1, 1, 101, 1, H);
        vm.expectRevert(Market.Paused.selector);
        m.rotateX25519Key(N, Y);
        m.setRelayOnline(N, false);
        vm.expectRevert(Market.Paused.selector);
        m.setRelayOnline(N, true);
        vm.stopPrank();
        m.setRelayStatus(N, 3, H);
        m.setPaused(false);
        vm.prank(OP);
        vm.expectRevert(Market.InvalidStatus.selector);
        m.setRelayOnline(N, true);
        m.setRelayStatus(N, 1, H);
        vm.prank(OP);
        m.setRelayOnline(N, true);
        m.setRelayStatus(N, 3, H);
        m.setPaused(true);
        vm.startPrank(OP);
        m.setRelayOnline(N, false);
        m.deregisterRelay(N);
        vm.stopPrank();
    }

    function testRotateAndDeregisterAreFinal() public {
        vm.startPrank(OP);
        m.updateQuote(N, 5, 1, 1, 120, 1, H);
        vm.expectRevert(Market.InvalidIdentity.selector);
        m.rotateX25519Key(N, 0);
        m.rotateX25519Key(N, Y);
        vm.stopPrank();
        assertEq(m.x25519ToNodePub(X), 0, "released old key");
        assertEq(m.x25519ToNodePub(Y), N, "rotated");
        m.deregisterRelay(N);
        assertEq(m.activeRelayCount(), 0, "inactive");
        assertEq(m.relayCount(), 1, "history retained");
        assertEq(m.getRelay(N).quoteHash, H, "preserve anchor");
        assertEq(m.getRelay(N).status, 4, "tombstone");
        assertEq(m.x25519ToNodePub(Y), 0, "released new key");
        vm.expectRevert(Market.RelayInactive.selector);
        m.setRelayStatus(N, 1, H);
        vm.startPrank(OP);
        vm.expectRevert(Market.RelayInactive.selector);
        m.deregisterRelay(N);
        vm.expectRevert(Market.RelayInactive.selector);
        m.updateQuote(N, 2, 1, 1, 120, 2, H);
        vm.expectRevert(Market.RelayInactive.selector);
        m.setRelayOnline(N, true);
        vm.expectRevert(Market.RelayInactive.selector);
        m.rotateX25519Key(N, X);
        vm.expectRevert(Market.NodeAlreadyRegistered.selector);
        m.registerRelay(N, X, A, 1, 2000, 1, 1);
        vm.stopPrank();
        m.registerRelay(H, Y, A, 1, 2000, 1, 1);
        assertEq(m.x25519ToNodePub(Y), H, "reassigned to live node");
        assertEq(m.getRelay(N).x25519Pub, Y, "historical key retained");
    }
}
