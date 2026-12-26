// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {LabTreasury, DVPNVoucherTreasury} from "../src/LabTreasury.sol";
import {TestBase} from "./TestBase.sol";

interface SignerVM {
    function addr(uint256) external returns (address);
    function sign(uint256, bytes32) external returns (uint8, bytes32, bytes32);
}

contract LabTest is TestBase {
    SignerVM constant signer = SignerVM(address(vm));
    LabTreasury t;
    LabTreasury.Genesis g;
    address buyer = address(123);
    bytes32 node = keccak256("relay");
    bytes32 grant = keccak256("grant");
    bytes32 opening = keccak256("one");
    bytes16 commitment;

    function setUp() public {
        vm.warp(1000);
        g.owners = [address(101), address(102), address(103)];
        g.validators = [signer.addr(1), signer.addr(2), signer.addr(3)];
        for (uint160 i; i < 5; i++) {
            g.operators[i] = address(i + 10);
        }
        g.buyer = buyer;
        g.budget = 5000;
        g.denom = 5000;
        g.start = 999;
        g.end = 3000;
        g.keyId = bytes16(keccak256("key"));
        g.keyHash = keccak256("pub");
        g.session = grant;
        t = new LabTreasury(g, address(11), address(12), 5);
        vm.startPrank(buyer);
        t.register(node, grant);
        t.stake(node, 1000);
        vm.stopPrank();
        commitment = bytes16(keccak256(abi.encodePacked("dvpn/refund/v2", buyer, opening)));
    }

    function proof(bytes memory action, bytes16 c) internal returns (LabTreasury.Signature[2] memory s) {
        bytes32 d = keccak256(abi.encode(t.domain(), keccak256(action), c));
        (s[0].v, s[0].r, s[0].s) = signer.sign(1, d);
        (s[1].v, s[1].r, s[1].s) = signer.sign(3, d);
    }

    function pass(bytes memory action) internal {
        uint64 n = t.nonce();
        vm.prank(g.owners[0]);
        t.vote(n, action);
        vm.prank(g.owners[2]);
        t.vote(n, action);
    }

    function testGovernance() public {
        bytes memory a = abi.encodeCall(t.setPaused, (true));
        vm.expectRevert(DVPNVoucherTreasury.UnauthorizedAdmin.selector);
        vm.prank(address(11));
        t.setPaused(true);
        vm.expectRevert(DVPNVoucherTreasury.UnauthorizedAdmin.selector);
        vm.prank(address(11));
        t.setVva(buyer);
        vm.prank(g.owners[0]);
        t.vote(0, a);
        assertTrue(!t.paused(), "single voter");
        vm.expectRevert(LabTreasury.InvalidVote.selector);
        vm.prank(g.owners[0]);
        t.vote(0, a);
        vm.expectRevert(LabTreasury.InvalidVote.selector);
        vm.prank(g.owners[1]);
        t.vote(0, abi.encodeCall(t.setVva, (buyer)));
        vm.prank(g.owners[1]);
        t.vote(0, a);
        assertTrue(t.paused(), "quorum");
        vm.expectRevert(LabTreasury.InvalidVote.selector);
        vm.prank(g.owners[2]);
        t.vote(0, a);
    }

    function testSeparateCommitteesAndActionDomains() public {
        bytes memory op = abi.encodeCall(t.depositCredit, (buyer, 1000));
        vm.expectRevert(LabTreasury.InvalidVote.selector);
        vm.prank(g.validators[0]);
        t.vote(0, op);
        LabTreasury.Signature[2] memory signatures = proof(op, 0);
        vm.expectRevert(LabTreasury.InvalidProof.selector);
        t.attest(op, 0, signatures);
        assertEq(t.accounts(buyer), 4000, "service cannot mint");
        g.validators[2] = g.owners[1];
        vm.expectRevert(LabTreasury.InvalidCommittee.selector);
        new LabTreasury(g, address(11), address(12), 5);
    }

    function testPauseAndOperatorOwnership() public {
        vm.expectRevert(LabTreasury.InvalidRelay.selector);
        t.exit(node);
        pass(abi.encodeCall(t.setPaused, (true)));
        vm.startPrank(buyer);
        vm.expectRevert(DVPNVoucherTreasury.Paused.selector);
        t.stake(node, 1);
        vm.expectRevert(DVPNVoucherTreasury.Paused.selector);
        t.register(grant, node);
        vm.expectRevert(DVPNVoucherTreasury.Paused.selector);
        t.buyVoucherBatch(g.keyId, 1, grant, grant);
        t.exit(node);
        vm.warp(1010);
        vm.expectRevert(LabTreasury.Locked.selector);
        t.unlock(node);
        vm.warp(1011);
        t.unlock(node);
        vm.stopPrank();
        pass(abi.encodeCall(t.setPaused, (false)));
        vm.prank(buyer);
        vm.expectRevert(LabTreasury.InvalidRelay.selector);
        t.stake(node, 1000);
        assertEq(t.totalStaked(), 0, "exit complete");
    }

    function testServiceAndExit() public {
        pass(abi.encodeCall(t.depositCredit, (buyer, 1000)));
        vm.prank(buyer);
        t.buyVoucherBatch(g.keyId, 1, grant, grant);
        DVPNVoucherTreasury.RedeemParams memory p;
        p.nullifier = p.grantHash = p.issuerPub = p.redeemPub = p.redeemAuthDigest = grant;
        p.keyId = p.grantId = p.circId = g.keyId;
        p.nodePub = node;
        p.maxBytes = 5000;
        p.pricePerByte = 1;
        p.issuedAt = 1000;
        p.expiresAt = 1020;
        bytes memory a = abi.encodeCall(t.redeemGrant, (p));
        LabTreasury.Signature[2] memory s = proof(a, commitment);
        vm.expectRevert(LabTreasury.InvalidProof.selector);
        t.attest(a, bytes16(0), s);
        t.attest(a, commitment, s);
        vm.expectRevert(LabTreasury.InvalidProof.selector);
        t.attest(a, commitment, s);
        vm.prank(buyer);
        t.exit(node);
        vm.expectRevert(DVPNVoucherTreasury.UnauthorizedVva.selector);
        vm.prank(address(12));
        t.settleReceipt(grant, 1, node, 1200, 1);
        a = abi.encodeCall(t.settleReceipt, (grant, 1, node, 1200, 1));
        s = proof(a, 0);
        LabTreasury.Signature[2] memory bad;
        bad[0] = bad[1] = s[0];
        vm.expectRevert(LabTreasury.InvalidProof.selector);
        t.attest(a, 0, bad);
        assertEq(t.totalRelayBalance(), 0, "one signer paid");
        pass(abi.encodeCall(t.setDefaultSettlementGrace, (1)));
        pass(abi.encodeCall(t.setPaused, (true)));
        vm.expectRevert(DVPNVoucherTreasury.Paused.selector);
        t.attest(a, 0, s);
        pass(abi.encodeCall(t.setPaused, (false)));
        vm.warp(1025);
        t.attest(a, 0, s);
        assertEq(t.totalRelayBalance(), 1200, "settle in grace");
        pass(abi.encodeCall(t.setPaused, (true)));
        vm.startPrank(buyer);
        vm.expectRevert(DVPNVoucherTreasury.RefundTooEarly.selector);
        t.refundExpired(grant, opening);
        vm.expectRevert(LabTreasury.Locked.selector);
        t.unlock(node);
        vm.warp(1026);
        vm.expectRevert(LabTreasury.InvalidProof.selector);
        t.refundExpired(grant, node);
        vm.stopPrank();
        vm.expectRevert(LabTreasury.InvalidProof.selector);
        t.refundExpired(grant, opening);
        vm.startPrank(buyer);
        assertEq(t.refundExpired(grant, opening), 3800, "subtract paid");
        vm.expectRevert(DVPNVoucherTreasury.GrantAlreadyRefunded.selector);
        t.refundExpired(grant, opening);
        t.unlock(node);
        vm.expectRevert(LabTreasury.Locked.selector);
        t.unlock(node);
        t.collect(node);
        assertEq(t.accounts(buyer), 6000, "round trip");
    }
}
