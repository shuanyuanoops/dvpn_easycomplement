// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {DVPNVoucherTreasury} from "../src/DVPNVoucherTreasury.sol";
import {TestBase, Vm} from "./TestBase.sol";

contract DVPNVoucherTreasuryTest is TestBase {
    DVPNVoucherTreasury internal treasury;

    address internal constant ADMIN = address(0xA11CE01);
    address internal constant VVA = address(0x55A0001);
    address internal constant ALICE = address(0x1001);
    address internal constant ALICE_REFUND = address(0x1002);
    address internal constant BOB = address(0x2001);
    address internal constant ATTACKER = address(0xBAD1);

    bytes16 internal constant KEY1 = bytes16(keccak256("keyset-1"));
    bytes16 internal constant KEY2 = bytes16(keccak256("keyset-2"));
    bytes32 internal constant PUBKEY_HASH1 = keccak256("rsa-2048-pub-der-1");
    bytes32 internal constant RELAY1 = keccak256("relay-ed25519-pub-1");
    bytes32 internal constant RELAY2 = keccak256("relay-ed25519-pub-2");
    bytes32 internal constant REDEEM_PUB1 = keccak256("voucher-ephemeral-redeem-pub-1");
    bytes32 internal constant REDEEM_PUB2 = keccak256("voucher-ephemeral-redeem-pub-2");
    bytes32 internal constant ISSUER_PUB1 = keccak256("vva-ed25519-issuer-pub-1");

    uint64 internal constant DENOM = 60_000;
    uint64 internal constant GRACE = 300;
    uint64 internal constant START_TS = 1_700_000_000;

    function setUp() public {
        vm.warp(START_TS);
        vm.roll(100);
        treasury = new DVPNVoucherTreasury(ADMIN, VVA, GRACE);

        vm.prank(ADMIN);
        treasury.registerKeySet(KEY1, DENOM, START_TS - 60, START_TS + 1 days, PUBKEY_HASH1);
    }

    function _depositAndBuy(
        address buyer,
        bytes16 keyId,
        uint32 count,
        bytes32 batchId,
        bytes32 commitment
    ) internal {
        uint256 cost = uint256(count) * uint256(DENOM);
        vm.prank(ADMIN);
        treasury.depositCredit(buyer, cost);

        vm.prank(buyer);
        treasury.buyVoucherBatch(keyId, count, batchId, commitment);
    }

    function _defaultRedeemParams(
        bytes32 nullifier,
        bytes32 grantHash,
        bytes32 nodePub,
        uint64 maxBytes,
        uint64 pricePerByte,
        uint64 expiresAt
    ) internal view returns (DVPNVoucherTreasury.RedeemParams memory) {
        return DVPNVoucherTreasury.RedeemParams({
            nullifier: nullifier,
            grantHash: grantHash,
            keyId: KEY1,
            nodePub: nodePub,
            redeemPub: REDEEM_PUB1,
            issuerPub: ISSUER_PUB1,
            maxBytes: maxBytes,
            pricePerByte: pricePerByte,
            issuedAt: uint64(block.timestamp),
            expiresAt: expiresAt,
            grantId: bytes16(keccak256(abi.encode("gid", nullifier))),
            circId: bytes16(keccak256(abi.encode("cid", nullifier))),
            redeemAuthDigest: keccak256(abi.encode("auth", nullifier, grantHash))
        });
    }

    function _assertConserved() internal view {
        (bool conserved, uint256 issued, uint256 accts, uint256 res, uint256 locked, uint256 relays) =
            treasury.conservationStatus();
        assertTrue(conserved, "conservation status must be true");
        assertEq(accts + res + locked + relays, issued, "sum check mismatch");
    }

    // -------------------------------------------------------------------------
    // 1. Full Scheme A Lifecycle + Conservation
    // -------------------------------------------------------------------------

    function test_FullLifecycleAndConservation() public {
        bytes32 batchId = keccak256("batch-alice-1");
        bytes32 commitment = keccak256("ordered-blinded-leaves-10");
        _depositAndBuy(ALICE, KEY1, 5, batchId, commitment);

        assertEq(treasury.accounts(ALICE), 0, "alice balance after buy");
        DVPNVoucherTreasury.KeySet memory ks = treasury.getKeySet(KEY1);
        assertEq(ks.reserveBalance, 300_000, "reserve after 5 vouchers");

        DVPNVoucherTreasury.MintBatch memory mb = treasury.getMintBatch(batchId);
        assertEq(mb.buyer, ALICE, "batch buyer");
        assertEq(mb.keyId, KEY1, "batch keyId");
        assertEq(mb.count, 5, "batch count");
        assertEq(mb.totalCost, 300_000, "batch cost");
        assertEq(mb.commitment, commitment, "batch commitment");

        // Redeem 1 voucher into a Grant (maxBytes=15000, price=3 => maxCost=45000 <= 60000)
        bytes32 null1 = keccak256("nullifier-1");
        bytes32 gh1 = keccak256("grant-1");
        uint64 exp1 = START_TS + 600;
        DVPNVoucherTreasury.RedeemParams memory rp =
            _defaultRedeemParams(null1, gh1, RELAY1, 15_000, 3, exp1);

        vm.roll(123);
        vm.prank(VVA);
        treasury.redeemGrant(rp);

        // Relay verifies authoritative on-chain Grant backing
        {
            (bool valid, uint64 lockedBal, uint64 lockedGrace) =
                treasury.verifyGrantBacking(gh1, null1, RELAY1, 15_000, 3, exp1);
            assertTrue(valid, "relay backing verification should pass");
            assertEq(lockedBal, DENOM, "initial locked balance");
            assertEq(lockedGrace, GRACE, "locked settlement grace");
        }

        // Stateless VVA lookup by nullifier
        {
            (
                DVPNVoucherTreasury.NullifierStatus nStatus,
                bytes32 lookedUpGH,
                DVPNVoucherTreasury.GrantRecord memory rec
            ) = treasury.getGrantByNullifier(null1);
            assertEq(uint256(nStatus), uint256(DVPNVoucherTreasury.NullifierStatus.GRANT), "nullifier status");
            assertEq(lookedUpGH, gh1, "grantHash lookup");
            assertEq(rec.createdBlock, 123, "createdBlock packed accurately");
            assertEq(rec.redeemPub, REDEEM_PUB1, "redeemPub stored for stateless refund verify");
        }

        // Incremental Settlement #1: 4,800 bytes * 3 = 14,400 + exact replay idempotency
        {
            bytes32 d1 = keccak256("rcpt-1");
            vm.prank(VVA);
            (uint64 db1, uint64 da1, bool idem1) = treasury.settleReceipt(gh1, 1, d1, 4_800, 4);
            assertEq(db1, 4_800, "deltaBytes 1");
            assertEq(da1, 14_400, "deltaAmount 1");
            assertFalse(idem1, "first settle not idempotent");
            assertEq(treasury.relayBalances(RELAY1), 14_400, "relay bal after settle 1");

            vm.prank(VVA);
            (uint64 db1r, uint64 da1r, bool idem1r) = treasury.settleReceipt(gh1, 1, d1, 4_800, 4);
            assertEq(db1r, 0, "replay deltaBytes");
            assertEq(da1r, 0, "replay deltaAmount");
            assertTrue(idem1r, "replay idempotent flag");
            assertEq(treasury.relayBalances(RELAY1), 14_400, "relay bal unchanged on replay");
        }

        // Incremental Settlement #2: 12,000 cumBytes => delta 7,200 * 3 = 21,600 (total 36,000)
        {
            bytes32 d2 = keccak256("rcpt-2");
            vm.prank(VVA);
            (uint64 db2, uint64 da2, bool idem2) = treasury.settleReceipt(gh1, 2, d2, 12_000, 10);
            assertEq(db2, 7_200, "deltaBytes 2");
            assertEq(da2, 21_600, "deltaAmount 2");
            assertFalse(idem2, "second settle not idempotent");
            assertEq(treasury.relayBalances(RELAY1), 36_000, "relay bal after settle 2");
        }

        // Warp strictly past expiry + grace and claim unused Grant refund (60,000 - 36,000 = 24,000)
        vm.warp(uint256(exp1) + uint256(GRACE) + 1);
        vm.prank(VVA);
        uint64 refAmt = treasury.claimGrantRefund(gh1, ALICE_REFUND);
        assertEq(refAmt, 24_000, "refunded unused grant balance");
        assertEq(treasury.accounts(ALICE_REFUND), 24_000, "refund credited to ALICE_REFUND");

        // Also refund 1 unused voucher directly from reserve to ALICE_REFUND
        bytes32 null2 = keccak256("nullifier-unused-2");
        vm.prank(VVA);
        uint64 unusedRef = treasury.refundUnusedVoucher(null2, KEY1, ALICE_REFUND);
        assertEq(unusedRef, DENOM, "unused voucher refund amount");
        assertEq(treasury.accounts(ALICE_REFUND), 24_000 + DENOM, "total refunded balance");

        _assertConserved();
        assertEq(treasury.totalIssued(), 300_000, "totalIssued");
        assertEq(treasury.totalAccountsBalance(), 84_000, "totalAccountsBalance");
        assertEq(treasury.totalIssuerReserve(), 180_000, "3 remaining vouchers in reserve");
        assertEq(treasury.totalGrantLocked(), 0, "no locked balance remaining");
        assertEq(treasury.totalRelayBalance(), 36_000, "relay total");
    }

    // -------------------------------------------------------------------------
    // 2. Access Control & User Balance Isolation (VVA Cannot Debit Users)
    // -------------------------------------------------------------------------

    function test_AccessControlAndUserIsolation() public {
        // Non-admin cannot deposit or manage keysets/pause/roles
        vm.prank(ATTACKER);
        vm.expectRevert(DVPNVoucherTreasury.UnauthorizedAdmin.selector);
        treasury.depositCredit(ATTACKER, 1000);

        vm.prank(VVA);
        vm.expectRevert(DVPNVoucherTreasury.UnauthorizedAdmin.selector);
        treasury.depositCredit(ALICE, 1000);

        vm.prank(VVA);
        vm.expectRevert(DVPNVoucherTreasury.UnauthorizedAdmin.selector);
        treasury.setPaused(true);

        // Credit ALICE: VVA CANNOT buy vouchers using ALICE's account balance
        vm.prank(ADMIN);
        treasury.depositCredit(ALICE, DENOM);

        vm.prank(VVA);
        vm.expectRevert(DVPNVoucherTreasury.InsufficientBalance.selector);
        treasury.buyVoucherBatch(KEY1, 1, keccak256("vva-steal-attempt"), keccak256("c"));
        assertEq(treasury.accounts(ALICE), DENOM, "alice balance untouched by VVA");

        // Non-VVA cannot call redeem/settle/refund
        vm.prank(ALICE);
        treasury.buyVoucherBatch(KEY1, 1, keccak256("b1"), keccak256("c1"));

        DVPNVoucherTreasury.RedeemParams memory rp = _defaultRedeemParams(
            keccak256("n1"),
            keccak256("g1"),
            RELAY1,
            10_000,
            2,
            START_TS + 600
        );
        vm.prank(ATTACKER);
        vm.expectRevert(DVPNVoucherTreasury.UnauthorizedVva.selector);
        treasury.redeemGrant(rp);

        vm.prank(ADMIN);
        vm.expectRevert(DVPNVoucherTreasury.UnauthorizedVva.selector);
        treasury.redeemGrant(rp);

        // Accidental ETH transfer must fail (no payable receive/fallback)
        vm.deal(ALICE, 1 ether);
        vm.prank(ALICE);
        (bool ok,) = address(treasury).call{value: 0.1 ether}("");
        assertFalse(ok, "treasury must reject raw ETH");
    }

    // -------------------------------------------------------------------------
    // 3. Batch Purchase, Double-Spend & KeySet Lifecycle
    // -------------------------------------------------------------------------

    function test_BatchPurchaseValidationAndDuplicateRejection() public {
        vm.prank(ADMIN);
        treasury.depositCredit(ALICE, DENOM * 3);

        bytes32 batchId = keccak256("dup-batch");
        bytes32 comm = keccak256("comm-1");

        // Zero count / zero batchId / zero commitment rejected
        vm.startPrank(ALICE);
        vm.expectRevert(DVPNVoucherTreasury.InvalidBatch.selector);
        treasury.buyVoucherBatch(KEY1, 0, batchId, comm);

        vm.expectRevert(DVPNVoucherTreasury.InvalidBatch.selector);
        treasury.buyVoucherBatch(KEY1, 1, bytes32(0), comm);

        vm.expectRevert(DVPNVoucherTreasury.InvalidBatch.selector);
        treasury.buyVoucherBatch(KEY1, 1, batchId, bytes32(0));

        // First purchase succeeds
        treasury.buyVoucherBatch(KEY1, 2, batchId, comm);

        // Duplicate batchId rejected
        vm.expectRevert(DVPNVoucherTreasury.BatchAlreadyExists.selector);
        treasury.buyVoucherBatch(KEY1, 1, batchId, keccak256("comm-2"));

        // Insufficient balance rejected (only 1 * DENOM left)
        vm.expectRevert(DVPNVoucherTreasury.InsufficientBalance.selector);
        treasury.buyVoucherBatch(KEY1, 2, keccak256("b2"), keccak256("comm-3"));
        vm.stopPrank();

        _assertConserved();
    }

    function test_DoubleSpendBlockedAcrossRedeemAndUnusedRefund() public {
        _depositAndBuy(ALICE, KEY1, 3, keccak256("b-ds"), keccak256("c-ds"));

        bytes32 null1 = keccak256("null-ds-1");
        bytes32 gh1 = keccak256("gh-ds-1");
        DVPNVoucherTreasury.RedeemParams memory rp1 =
            _defaultRedeemParams(null1, gh1, RELAY1, 10_000, 3, START_TS + 600);

        vm.startPrank(VVA);
        treasury.redeemGrant(rp1);

        // Second redeem with same nullifier rejected (even with different grantHash)
        DVPNVoucherTreasury.RedeemParams memory rp1Dup =
            _defaultRedeemParams(null1, keccak256("gh-ds-1b"), RELAY2, 10_000, 3, START_TS + 600);
        vm.expectRevert(DVPNVoucherTreasury.NullifierAlreadyUsed.selector);
        treasury.redeemGrant(rp1Dup);

        // Unused voucher refund on already-redeemed nullifier rejected
        vm.expectRevert(DVPNVoucherTreasury.NullifierAlreadyUsed.selector);
        treasury.refundUnusedVoucher(null1, KEY1, ALICE_REFUND);

        // Refund unused null2, then attempt to redeem or refund null2 again -> both rejected
        bytes32 null2 = keccak256("null-ds-2");
        treasury.refundUnusedVoucher(null2, KEY1, ALICE_REFUND);

        DVPNVoucherTreasury.RedeemParams memory rp2 =
            _defaultRedeemParams(null2, keccak256("gh-ds-2"), RELAY1, 10_000, 3, START_TS + 600);
        vm.expectRevert(DVPNVoucherTreasury.NullifierAlreadyUsed.selector);
        treasury.redeemGrant(rp2);

        vm.expectRevert(DVPNVoucherTreasury.NullifierAlreadyUsed.selector);
        treasury.refundUnusedVoucher(null2, KEY1, ALICE_REFUND);
        vm.stopPrank();

        _assertConserved();
    }

    function test_KeySetRotationRetirementExpiryAndRevocation() public {
        _depositAndBuy(ALICE, KEY1, 3, keccak256("b-ks"), keccak256("c-ks"));
        vm.prank(ADMIN);
        treasury.depositCredit(ALICE, DENOM * 2);

        // Rotate KEY1 -> KEY2: KEY1 becomes RETIRED, KEY2 becomes ACTIVE
        vm.prank(ADMIN);
        treasury.rotateKeySet(KEY1, KEY2, DENOM, START_TS - 60, START_TS + 2 days, keccak256("rsa-2"));

        // Cannot buy new vouchers on RETIRED KEY1
        vm.prank(ALICE);
        vm.expectRevert(DVPNVoucherTreasury.KeySetNotActive.selector);
        treasury.buyVoucherBatch(KEY1, 1, keccak256("b-retired"), keccak256("c"));

        // CAN still redeem existing valid voucher on RETIRED KEY1
        vm.prank(VVA);
        treasury.redeemGrant(
            _defaultRedeemParams(
                keccak256("n-ret-1"), keccak256("g-ret-1"), RELAY1, 10_000, 2, START_TS + 600
            )
        );

        // Warp past KEY1 expiry: redeem fails, BUT refundUnusedVoucher STILL SUCCEEDS!
        vm.warp(START_TS + 1 days + 1);
        vm.startPrank(VVA);
        vm.expectRevert(DVPNVoucherTreasury.KeySetExpired.selector);
        treasury.redeemGrant(
            _defaultRedeemParams(
                keccak256("n-exp"), keccak256("g-exp"), RELAY1, 10_000, 2, START_TS + 1 days + 100
            )
        );

        uint64 refExp = treasury.refundUnusedVoucher(keccak256("n-exp-refund"), KEY1, ALICE_REFUND);
        assertEq(refExp, DENOM, "expired non-revoked keyset unused voucher must be refundable");
        vm.stopPrank();

        // Revoke KEY1: remaining voucher can neither redeem nor refundUnusedVoucher
        vm.prank(ADMIN);
        treasury.revokeKeySet(KEY1);

        vm.prank(VVA);
        vm.expectRevert(DVPNVoucherTreasury.KeySetRevoked.selector);
        treasury.refundUnusedVoucher(keccak256("n-revoked"), KEY1, ALICE_REFUND);

        // KEY2 is still ACTIVE and usable
        vm.prank(ALICE);
        treasury.buyVoucherBatch(KEY2, 1, keccak256("b-key2"), keccak256("c-key2"));

        _assertConserved();
    }

    // -------------------------------------------------------------------------
    // 4. Redeem Validation, Event Payload & Relay Verification
    // -------------------------------------------------------------------------

    function test_RedeemBoundsAndStatelessEventRecovery() public {
        _depositAndBuy(ALICE, KEY1, 1, keccak256("b-rec"), keccak256("c-rec"));

        // MaxCost > Denomination rejected (20_001 * 3 = 60_003 > 60_000)
        vm.prank(VVA);
        vm.expectRevert(DVPNVoucherTreasury.MaxCostExceedsDenomination.selector);
        treasury.redeemGrant(
            _defaultRedeemParams(
                keccak256("n-over"), keccak256("g-over"), RELAY1, 20_001, 3, START_TS + 600
            )
        );

        // Grant expiry > KeySet expiry rejected
        vm.prank(VVA);
        vm.expectRevert(DVPNVoucherTreasury.GrantExpiryExceedsKeySet.selector);
        treasury.redeemGrant(
            _defaultRedeemParams(
                keccak256("n-exp2"), keccak256("g-exp2"), RELAY1, 10_000, 3, START_TS + 1 days + 1
            )
        );

        // Record logs and check GrantFunded carries exact recovery fields
        bytes32 null1 = keccak256("n-event");
        bytes32 gh1 = keccak256("g-event");
        uint64 exp1 = START_TS + 600;
        DVPNVoucherTreasury.RedeemParams memory rp =
            _defaultRedeemParams(null1, gh1, RELAY1, 10_000, 3, exp1);

        vm.recordLogs();
        vm.prank(VVA);
        treasury.redeemGrant(rp);

        {
            Vm.Log[] memory logs = vm.getRecordedLogs();
            assertEq(logs.length, 1, "expected exactly 1 GrantFunded event");
            assertEq(logs[0].topics[1], null1, "indexed nullifier");
            assertEq(logs[0].topics[2], gh1, "indexed grantHash");
            assertEq(bytes16(logs[0].topics[3]), KEY1, "indexed keyId");

            (
                bytes32 evNodePub,
                bytes32 evRedeemPub,
                uint64 evMaxBytes,
                uint64 evPrice,
                uint64 evFunded,
                DVPNVoucherTreasury.GrantRecoveryMeta memory evRec
            ) = abi.decode(
                logs[0].data,
                (bytes32, bytes32, uint64, uint64, uint64, DVPNVoucherTreasury.GrantRecoveryMeta)
            );
            assertEq(evNodePub, RELAY1, "event nodePub");
            assertEq(evRedeemPub, REDEEM_PUB1, "event redeemPub");
            assertEq(evMaxBytes, 10_000, "event maxBytes");
            assertEq(evPrice, 3, "event price");
            assertEq(evFunded, DENOM, "event fundedAmount");
            assertEq(evRec.grantId, rp.grantId, "event grantId");
            assertEq(evRec.circId, rp.circId, "event circId");
            assertEq(evRec.issuedAt, rp.issuedAt, "event issuedAt");
            assertEq(evRec.expiresAt, exp1, "event expiresAt");
            assertEq(evRec.settlementGrace, GRACE, "event grace");
            assertEq(evRec.issuerPub, ISSUER_PUB1, "event issuerPub");
            assertEq(evRec.redeemAuthDigest, rp.redeemAuthDigest, "event redeemAuthDigest");
        }

        // Verify relay backing catches tampered fields
        (bool badRelay,,) = treasury.verifyGrantBacking(gh1, null1, RELAY2, 10_000, 3, exp1);
        assertFalse(badRelay, "wrong nodePub must fail verifyGrantBacking");
        (bool badPrice,,) = treasury.verifyGrantBacking(gh1, null1, RELAY1, 10_000, 4, exp1);
        assertFalse(badPrice, "wrong price must fail verifyGrantBacking");
    }

    // -------------------------------------------------------------------------
    // 5. Settlement Edge Cases & Zero-Overlap Grace Boundary
    // -------------------------------------------------------------------------

    function test_SettlementStrictnessAndZeroOverlapTimeBoundary() public {
        _depositAndBuy(ALICE, KEY1, 1, keccak256("b-set"), keccak256("c-set"));
        bytes32 null1 = keccak256("n-set");
        bytes32 gh1 = keccak256("g-set");
        uint64 exp1 = START_TS + 600;

        vm.prank(VVA);
        treasury.redeemGrant(_defaultRedeemParams(null1, gh1, RELAY1, 10_000, 3, exp1));

        // Changing defaultSettlementGrace later MUST NOT mutate in-flight Grant's locked grace
        vm.prank(ADMIN);
        treasury.setDefaultSettlementGrace(10);
        assertEq(treasury.getGrant(gh1).settlementGrace, GRACE, "in-flight grant grace must stay locked");

        vm.startPrank(VVA);
        // Settle seq=2, 4000 bytes
        treasury.settleReceipt(gh1, 2, keccak256("d2"), 4_000, 4);

        // Same seq=2, different digest -> ConflictingReceipt
        vm.expectRevert(DVPNVoucherTreasury.ConflictingReceipt.selector);
        treasury.settleReceipt(gh1, 2, keccak256("d2-evil"), 4_000, 4);

        // Same seq=2, same digest, different bytes -> ConflictingReceipt
        vm.expectRevert(DVPNVoucherTreasury.ConflictingReceipt.selector);
        treasury.settleReceipt(gh1, 2, keccak256("d2"), 5_000, 5);

        // Older seq=1 -> StaleReceipt
        vm.expectRevert(DVPNVoucherTreasury.StaleReceipt.selector);
        treasury.settleReceipt(gh1, 1, keccak256("d1"), 2_000, 2);

        // Regressing cumBytes or cumPackets -> ReceiptRegression
        vm.expectRevert(DVPNVoucherTreasury.ReceiptRegression.selector);
        treasury.settleReceipt(gh1, 3, keccak256("d3a"), 3_999, 5);

        vm.expectRevert(DVPNVoucherTreasury.ReceiptRegression.selector);
        treasury.settleReceipt(gh1, 3, keccak256("d3b"), 5_000, 3);

        // Zero incremental bytes -> ZeroIncrementalBytes
        vm.expectRevert(DVPNVoucherTreasury.ZeroIncrementalBytes.selector);
        treasury.settleReceipt(gh1, 3, keccak256("d3c"), 4_000, 5);

        // Exceeds maxBytes (10_000) -> ExceedsMaxBytes
        vm.expectRevert(DVPNVoucherTreasury.ExceedsMaxBytes.selector);
        treasury.settleReceipt(gh1, 3, keccak256("d3d"), 10_001, 10);

        // Exact boundary timestamp == exp1 + GRACE: settlement ALLOWED, refund REJECTED
        vm.warp(uint256(exp1) + uint256(GRACE));
        vm.expectRevert(DVPNVoucherTreasury.RefundTooEarly.selector);
        treasury.claimGrantRefund(gh1, ALICE_REFUND);

        (uint64 db, uint64 da, bool idem) = treasury.settleReceipt(gh1, 3, keccak256("d3-ok"), 6_000, 6);
        assertEq(db, 2_000, "boundary deltaBytes");
        assertEq(da, 6_000, "boundary deltaAmount");
        assertFalse(idem, "boundary not idempotent");

        // Exact boundary timestamp == exp1 + GRACE + 1: settlement REJECTED, refund ALLOWED
        vm.warp(uint256(exp1) + uint256(GRACE) + 1);
        vm.expectRevert(DVPNVoucherTreasury.SettlementWindowClosed.selector);
        treasury.settleReceipt(gh1, 4, keccak256("d4-late"), 7_000, 7);

        // Zero recipient rejected
        vm.expectRevert(DVPNVoucherTreasury.ZeroAddress.selector);
        treasury.claimGrantRefund(gh1, address(0));

        uint64 refAmt = treasury.claimGrantRefund(gh1, ALICE_REFUND);
        assertEq(refAmt, DENOM - 18_000, "remaining locked refunded");

        // Double refund rejected
        vm.expectRevert(DVPNVoucherTreasury.GrantAlreadyRefunded.selector);
        treasury.claimGrantRefund(gh1, ALICE_REFUND);
        vm.stopPrank();

        // Relay verification returns false after refund
        (bool validAfter,,) = treasury.verifyGrantBacking(gh1, null1, RELAY1, 10_000, 3, exp1);
        assertFalse(validAfter, "refunded grant must fail verifyGrantBacking");

        _assertConserved();
    }

    function test_FullySettledGrantRefundZeroFinalizesCleanly() public {
        _depositAndBuy(ALICE, KEY1, 1, keccak256("b-full"), keccak256("c-full"));
        bytes32 gh = keccak256("g-full");
        uint64 exp = START_TS + 600;

        vm.startPrank(VVA);
        treasury.redeemGrant(_defaultRedeemParams(keccak256("n-full"), gh, RELAY1, 20_000, 3, exp));
        treasury.settleReceipt(gh, 1, keccak256("d-full"), 20_000, 20);
        assertEq(treasury.getGrant(gh).lockedBalance, 0, "fully paid grant has 0 locked");

        vm.warp(uint256(exp) + uint256(GRACE) + 1);
        uint64 refAmt = treasury.claimGrantRefund(gh, ALICE_REFUND);
        assertEq(refAmt, 0, "fully settled grant refunds 0 cleanly");
        assertTrue(treasury.getGrant(gh).refunded, "marked refunded");
        vm.stopPrank();

        _assertConserved();
    }

    // -------------------------------------------------------------------------
    // 6. Pause & Role Rotation
    // -------------------------------------------------------------------------

    function test_PauseAndRoleRotation() public {
        _depositAndBuy(ALICE, KEY1, 2, keccak256("b-p"), keccak256("c-p"));
        vm.prank(ADMIN);
        treasury.depositCredit(BOB, DENOM);

        vm.prank(ADMIN);
        treasury.setPaused(true);

        // User buy blocked while paused
        vm.prank(BOB);
        vm.expectRevert(DVPNVoucherTreasury.Paused.selector);
        treasury.buyVoucherBatch(KEY1, 1, keccak256("b-bob"), keccak256("c-bob"));

        // VVA redeem blocked while paused
        DVPNVoucherTreasury.RedeemParams memory rp = _defaultRedeemParams(
            keccak256("n-p"), keccak256("g-p"), RELAY1, 10_000, 3, START_TS + 600
        );
        vm.prank(VVA);
        vm.expectRevert(DVPNVoucherTreasury.Paused.selector);
        treasury.redeemGrant(rp);

        // Admin can still rotate VVA & unpause while paused
        address newVva = address(0x55A0002);
        vm.startPrank(ADMIN);
        treasury.setVva(newVva);
        treasury.setPaused(false);
        vm.stopPrank();

        // Old VVA immediately rejected
        vm.prank(VVA);
        vm.expectRevert(DVPNVoucherTreasury.UnauthorizedVva.selector);
        treasury.redeemGrant(rp);

        // New VVA succeeds
        vm.prank(newVva);
        treasury.redeemGrant(rp);

        _assertConserved();
    }

    function test_KeySetNotBeforeAndExistingGrantsUnaffectedByRotationOrRevocation() public {
        bytes16 futureKey = bytes16(keccak256("keyset-future"));
        vm.prank(ADMIN);
        treasury.registerKeySet(futureKey, DENOM, START_TS + 500, START_TS + 2 days, keccak256("rsa-f"));

        vm.prank(ADMIN);
        treasury.depositCredit(ALICE, DENOM * 2);

        // Before notBefore: buying fails with KeySetNotYetValid
        vm.prank(ALICE);
        vm.expectRevert(DVPNVoucherTreasury.KeySetNotYetValid.selector);
        treasury.buyVoucherBatch(futureKey, 1, keccak256("b-early"), keccak256("c-early"));

        // At notBefore: buying & redeeming succeed
        vm.warp(START_TS + 500);
        vm.prank(ALICE);
        treasury.buyVoucherBatch(futureKey, 1, keccak256("b-ok"), keccak256("c-ok"));

        bytes32 null1 = keccak256("n-unaffected");
        bytes32 gh1 = keccak256("g-unaffected");
        uint64 exp1 = START_TS + 1500;
        DVPNVoucherTreasury.RedeemParams memory rp = DVPNVoucherTreasury.RedeemParams({
            nullifier: null1,
            grantHash: gh1,
            keyId: futureKey,
            nodePub: RELAY1,
            redeemPub: REDEEM_PUB1,
            issuerPub: ISSUER_PUB1,
            maxBytes: 10_000,
            pricePerByte: 3,
            issuedAt: uint64(block.timestamp),
            expiresAt: exp1,
            grantId: bytes16(keccak256("gid-u")),
            circId: bytes16(keccak256("cid-u")),
            redeemAuthDigest: keccak256("rad-u")
        });
        vm.prank(VVA);
        treasury.redeemGrant(rp);

        // Rotate AND revoke funding KeySet AFTER Grant is funded:
        // Existing Grant settlement & refund MUST remain unaffected!
        vm.prank(ADMIN);
        treasury.revokeKeySet(futureKey);

        vm.prank(VVA);
        (uint64 db, uint64 da, bool idem) =
            treasury.settleReceipt(gh1, 1, keccak256("rcpt-u-1"), 4_000, 4);
        assertEq(db, 4_000, "settle after keyset revoke deltaBytes");
        assertEq(da, 12_000, "settle after keyset revoke deltaAmount");
        assertFalse(idem, "not idempotent");

        vm.warp(uint256(exp1) + uint256(GRACE) + 1);
        vm.prank(VVA);
        uint64 refAmt = treasury.claimGrantRefund(gh1, ALICE_REFUND);
        assertEq(refAmt, DENOM - 12_000, "refund after keyset revoke");
        _assertConserved();
    }
}
