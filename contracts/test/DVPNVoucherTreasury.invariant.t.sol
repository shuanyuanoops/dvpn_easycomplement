// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {DVPNVoucherTreasury} from "../src/DVPNVoucherTreasury.sol";
import {TestBase} from "./TestBase.sol";

/// @notice Stateful fuzz handler driving randomized sequences of deposits, batch
///         voucher purchases, Grant redemptions, incremental settlements, exact
///         replays, time advances, Grant refunds, and unused voucher refunds.
contract TreasuryHandler is TestBase {
    DVPNVoucherTreasury public immutable treasury;
    address public immutable admin;
    address public immutable vva;
    bytes16 public immutable keyId;
    uint64 public constant DENOM = 60_000;

    address[3] public users;
    bytes32[3] public relays;

    bytes32[] public trackedGrants;
    bytes32[] public trackedNullifiers;

    uint256 private _seqCounter;

    constructor(
        DVPNVoucherTreasury treasury_,
        address admin_,
        address vva_,
        bytes16 keyId_
    ) {
        treasury = treasury_;
        admin = admin_;
        vva = vva_;
        keyId = keyId_;

        users[0] = address(0x1101);
        users[1] = address(0x1102);
        users[2] = address(0x1103);

        relays[0] = keccak256("inv-relay-0");
        relays[1] = keccak256("inv-relay-1");
        relays[2] = keccak256("inv-relay-2");
    }

    function trackedGrantCount() external view returns (uint256) {
        return trackedGrants.length;
    }

    function trackedNullifierCount() external view returns (uint256) {
        return trackedNullifiers.length;
    }

    function actDeposit(uint256 userIdx, uint256 rawAmt) external {
        address u = users[userIdx % 3];
        uint256 amt = bound(rawAmt, 1, DENOM * 10);
        vm.prank(admin);
        treasury.depositCredit(u, amt);
    }

    function actBuyBatch(uint256 userIdx, uint256 rawCount) external {
        address u = users[userIdx % 3];
        uint256 bal = treasury.accounts(u);
        if (bal < DENOM) return;

        DVPNVoucherTreasury.KeySet memory ks = treasury.getKeySet(keyId);
        if (ks.status != DVPNVoucherTreasury.KeyStatus.ACTIVE || block.timestamp > ks.expiresAt) {
            return;
        }

        uint256 maxAffordable = bal / DENOM;
        if (maxAffordable > 5) maxAffordable = 5;
        uint32 count = uint32(bound(rawCount, 1, maxAffordable));

        _seqCounter++;
        bytes32 batchId = keccak256(abi.encode("batch", _seqCounter, u, count));
        bytes32 comm = keccak256(abi.encode("comm", _seqCounter));

        vm.prank(u);
        treasury.buyVoucherBatch(keyId, count, batchId, comm);
    }

    function actRedeem(uint256 relayIdx, uint256 rawPrice, uint256 rawTTL) external {
        DVPNVoucherTreasury.KeySet memory ks = treasury.getKeySet(keyId);
        if (
            ks.status == DVPNVoucherTreasury.KeyStatus.NONE ||
            ks.status == DVPNVoucherTreasury.KeyStatus.REVOKED ||
            block.timestamp >= ks.expiresAt ||
            ks.reserveBalance < DENOM
        ) {
            return;
        }

        uint64 price = uint64(bound(rawPrice, 1, 5));
        uint64 maxBytes = DENOM / price;
        if (maxBytes == 0) return;

        uint256 maxTTL = uint256(ks.expiresAt) - block.timestamp;
        if (maxTTL < 10) return;
        uint64 ttl = uint64(bound(rawTTL, 10, maxTTL > 3600 ? 3600 : maxTTL));

        _seqCounter++;
        bytes32 nullifier = keccak256(abi.encode("null", _seqCounter));
        bytes32 grantHash = keccak256(abi.encode("gh", _seqCounter));

        DVPNVoucherTreasury.RedeemParams memory rp = DVPNVoucherTreasury.RedeemParams({
            nullifier: nullifier,
            grantHash: grantHash,
            keyId: keyId,
            nodePub: relays[relayIdx % 3],
            redeemPub: keccak256(abi.encode("rpub", _seqCounter)),
            issuerPub: keccak256("inv-vva-issuer-pub"),
            maxBytes: maxBytes,
            pricePerByte: price,
            issuedAt: uint64(block.timestamp),
            expiresAt: uint64(block.timestamp) + ttl,
            grantId: bytes16(keccak256(abi.encode("gid", _seqCounter))),
            circId: bytes16(keccak256(abi.encode("cid", _seqCounter))),
            redeemAuthDigest: keccak256(abi.encode("rad", _seqCounter))
        });

        vm.prank(vva);
        treasury.redeemGrant(rp);

        trackedGrants.push(grantHash);
        trackedNullifiers.push(nullifier);
    }

    function actSettle(uint256 grantIdx, uint256 rawDeltaBytes, bool replayExact) external {
        if (trackedGrants.length == 0) return;
        bytes32 gh = trackedGrants[grantIdx % trackedGrants.length];
        DVPNVoucherTreasury.GrantRecord memory g = treasury.getGrant(gh);

        if (g.refunded || block.timestamp > uint256(g.expiresAt) + uint256(g.settlementGrace)) {
            return;
        }

        if (replayExact && g.lastSeq > 0) {
            vm.prank(vva);
            (, , bool idem) =
                treasury.settleReceipt(gh, g.lastSeq, g.lastDigest, g.paidBytes, g.paidPackets);
            assertTrue(idem, "exact replay must be idempotent");
            return;
        }

        if (g.paidBytes >= g.maxBytes) return;
        uint64 remaining = g.maxBytes - g.paidBytes;
        uint64 delta = uint64(bound(rawDeltaBytes, 1, remaining));
        uint64 newCumBytes = g.paidBytes + delta;
        uint64 newCumPackets = g.paidPackets + 1;
        uint64 newSeq = g.lastSeq + 1;
        bytes32 digest = keccak256(abi.encode("rcpt", gh, newSeq, newCumBytes, newCumPackets));

        vm.prank(vva);
        treasury.settleReceipt(gh, newSeq, digest, newCumBytes, newCumPackets);
    }

    function actClaimGrantRefund(uint256 grantIdx, uint256 userIdx) external {
        if (trackedGrants.length == 0) return;
        bytes32 gh = trackedGrants[grantIdx % trackedGrants.length];
        DVPNVoucherTreasury.GrantRecord memory g = treasury.getGrant(gh);
        if (g.refunded || block.timestamp <= uint256(g.expiresAt) + uint256(g.settlementGrace)) {
            return;
        }

        vm.prank(vva);
        treasury.claimGrantRefund(gh, users[userIdx % 3]);
    }

    function actRefundUnusedVoucher(uint256 userIdx) external {
        DVPNVoucherTreasury.KeySet memory ks = treasury.getKeySet(keyId);
        if (ks.status == DVPNVoucherTreasury.KeyStatus.REVOKED || ks.reserveBalance < DENOM) {
            return;
        }

        _seqCounter++;
        bytes32 nullifier = keccak256(abi.encode("unused-null", _seqCounter));
        vm.prank(vva);
        treasury.refundUnusedVoucher(nullifier, keyId, users[userIdx % 3]);
        trackedNullifiers.push(nullifier);
    }

    function actWarp(uint256 rawSeconds) external {
        uint256 delta = bound(rawSeconds, 1, 1800);
        vm.warp(block.timestamp + delta);
        vm.roll(block.number + 1);
    }
}

contract DVPNVoucherTreasuryInvariantTest is TestBase {
    DVPNVoucherTreasury internal treasury;
    TreasuryHandler internal handler;

    address internal constant ADMIN = address(0xA11CE01);
    address internal constant VVA = address(0x55A0001);
    bytes16 internal constant KEY1 = bytes16(keccak256("inv-keyset-1"));
    uint64 internal constant START_TS = 1_700_000_000;

    function setUp() public {
        vm.warp(START_TS);
        vm.roll(1);

        treasury = new DVPNVoucherTreasury(ADMIN, VVA, 300);
        vm.prank(ADMIN);
        treasury.registerKeySet(KEY1, 60_000, START_TS - 60, START_TS + 30 days, keccak256("inv-rsa-pub"));

        handler = new TreasuryHandler(treasury, ADMIN, VVA, KEY1);
        targetContract(address(handler));
    }

    function invariant_GlobalConservationAndExactBuckets() public view {
        (bool conserved, uint256 issued, uint256 accts, uint256 res, uint256 locked, uint256 relays) =
            treasury.conservationStatus();
        assertTrue(conserved, "global conservation violated");
        assertEq(accts + res + locked + relays, issued, "global sum mismatch");

        uint256 sumUsers;
        for (uint256 i = 0; i < 3; i++) {
            sumUsers += treasury.accounts(handler.users(i));
        }
        assertEq(sumUsers, accts, "tracked user balances must equal totalAccountsBalance");

        uint256 sumRelays;
        for (uint256 i = 0; i < 3; i++) {
            sumRelays += treasury.relayBalances(handler.relays(i));
        }
        assertEq(sumRelays, relays, "tracked relay balances must equal totalRelayBalance");

        assertEq(treasury.getKeySet(KEY1).reserveBalance, res, "keyset reserve must equal totalIssuerReserve");

        uint256 sumGrantLocked;
        uint256 n = handler.trackedGrantCount();
        for (uint256 i = 0; i < n; i++) {
            bytes32 gh = handler.trackedGrants(i);
            DVPNVoucherTreasury.GrantRecord memory g = treasury.getGrant(gh);
            assertTrue(g.exists, "tracked grant must exist");
            assertTrue(g.paidBytes <= g.maxBytes, "paidBytes exceeds maxBytes");

            uint256 paidAmt = uint256(g.paidBytes) * uint256(g.pricePerByte);
            assertEq(
                paidAmt + uint256(g.lockedBalance) + uint256(g.refundedAmount),
                uint256(g.fundedAmount),
                "per-grant exact conservation violated"
            );
            if (g.refunded) {
                assertEq(g.lockedBalance, 0, "refunded grant must have zero locked balance");
            }
            sumGrantLocked += g.lockedBalance;
        }
        assertEq(sumGrantLocked, locked, "tracked grant locked must equal totalGrantLocked");
    }

    function invariant_NullifierConsistency() public view {
        uint256 n = handler.trackedNullifierCount();
        for (uint256 i = 0; i < n; i++) {
            bytes32 nullifier = handler.trackedNullifiers(i);
            DVPNVoucherTreasury.NullifierRecord memory nr = treasury.getNullifier(nullifier);
            assertTrue(
                nr.status != DVPNVoucherTreasury.NullifierStatus.UNUSED,
                "tracked nullifier must be consumed"
            );
            if (nr.status == DVPNVoucherTreasury.NullifierStatus.GRANT) {
                DVPNVoucherTreasury.GrantRecord memory g = treasury.getGrant(nr.grantHash);
                assertTrue(g.exists, "grant nullifier must point to existing grant");
                assertEq(g.nullifier, nullifier, "grant reverse-link nullifier mismatch");
            } else {
                assertEq(nr.grantHash, bytes32(0), "refunded nullifier must not reference a grant");
            }
        }
    }
}
