// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title DVPNVoucherTreasury
/// @notice Minimal on-chain virtual test-credit custody and accounting ledger for
///         dVPN-sim Scheme A.
/// @dev Scope & trust model:
///      - Tracks non-monetary virtual test credits only (no ERC-20, no ETH custody).
///      - Go VVA continues to handle RFC 9474 RSA blind signatures, Ed25519
///        Redeem/Refund authorizations, dual-signed LinkReceipts, and onion routing.
///      - On-chain state is the authoritative source for balances, KeySet reserves,
///        Nullifier double-spend prevention, Grant locking, incremental settlement,
///        and post-grace refunds.
///      - v1 uses `onlyVva` for VVA-verified transitions and direct `msg.sender`
///        for user voucher-batch purchases (VVA cannot debit unspent user balances).
///      - v1 intentionally omits on-chain disputes and batch redeem/settle.
contract DVPNVoucherTreasury {
    // -------------------------------------------------------------------------
    // Constants & Types
    // -------------------------------------------------------------------------

    function SCOPE() public pure virtual returns (string memory) { return
        "dvpn-sim/scheme-a/virtual-test-credits/v1 (non-monetary test ledger; hybrid VVA trust model)"; }

    uint64 public constant MAX_SETTLEMENT_GRACE = 30 days;

    enum KeyStatus {
        NONE,
        ACTIVE,
        RETIRED,
        REVOKED
    }

    enum NullifierStatus {
        UNUSED,
        GRANT,
        REFUNDED
    }

    struct KeySet {
        uint64 denomination;
        uint64 notBefore;
        uint64 expiresAt;
        KeyStatus status;
        bytes32 pubKeyHash; // Optional SHA-256 commitment to 2048-bit RSA PubDER
        uint256 reserveBalance;
    }

    struct MintBatch {
        address buyer;
        bytes16 keyId;
        uint32 count;
        uint256 totalCost;
        bytes32 commitment; // keccak256(abi.encodePacked(sha256(blindedMsg_0)..sha256(blindedMsg_{N-1})))
    }

    struct NullifierRecord {
        NullifierStatus status;
        bytes32 grantHash; // Set iff status == GRANT
    }

    /// @dev Compact 8-slot Grant state.
    ///      `createdBlock` enables O(1) single-block GrantFunded event lookup for
    ///      stateless VVA crash recovery without storing hop-local CircID in storage.
    ///      `redeemPub` (ephemeral per-voucher Ed25519 pubkey) enables stateless
    ///      RefundAuthorization verification on ClaimGrantRefund.
    struct GrantRecord {
        bytes32 nullifier;
        bytes32 nodePub;
        bytes32 redeemPub;
        bytes32 lastDigest;
        bytes16 keyId;
        uint64 fundedAmount;
        uint64 lockedBalance;
        uint64 maxBytes;
        uint64 pricePerByte;
        uint64 expiresAt;
        uint64 settlementGrace;
        uint64 createdBlock;
        uint64 lastSeq;
        uint64 paidBytes;
        uint64 paidPackets;
        address refundedTo;
        uint64 refundedAmount;
        bool refunded;
        bool exists;
    }

    /// @dev Input bundle for `redeemGrant` to keep call frames shallow and readable.
    ///      `grantId`, `circId`, `issuedAt`, `issuerPub`, and `redeemAuthDigest`
    ///      are emitted in `GrantFunded` (not stored in storage) so VVA can
    ///      reconstruct the exact signed LinkGrant after a crash, even after
    ///      rotating its Ed25519 signing key. `peerPub` is intentionally excluded
    ///      so hop topology is never published on-chain.
    struct RedeemParams {
        bytes32 nullifier;
        bytes32 grantHash;
        bytes16 keyId;
        bytes32 nodePub;
        bytes32 redeemPub;
        bytes32 issuerPub;
        uint64 maxBytes;
        uint64 pricePerByte;
        uint64 issuedAt;
        uint64 expiresAt;
        bytes16 grantId;
        bytes16 circId;
        bytes32 redeemAuthDigest;
    }

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------

    error UnauthorizedAdmin();
    error UnauthorizedVva();
    error Paused();
    error ZeroAddress();
    error ZeroAmount();
    error InvalidKeyId();
    error InvalidKeySet();
    error KeySetAlreadyExists();
    error KeySetNotFound();
    error KeySetNotActive();
    error KeySetRevoked();
    error KeySetNotYetValid();
    error KeySetExpired();
    error InvalidBatch();
    error BatchAlreadyExists();
    error InsufficientBalance();
    error InsufficientReserve();
    error InvalidNullifier();
    error NullifierAlreadyUsed();
    error InvalidGrantParams();
    error GrantAlreadyExists();
    error GrantNotFound();
    error GrantAlreadyExpired();
    error GrantExpiryExceedsKeySet();
    error MaxCostExceedsDenomination();
    error InvalidReceipt();
    error SettlementWindowClosed();
    error GrantAlreadyRefunded();
    error ExceedsMaxBytes();
    error ConflictingReceipt();
    error StaleReceipt();
    error ReceiptRegression();
    error ZeroIncrementalBytes();
    error InsufficientGrantLocked();
    error RefundTooEarly();
    error InvalidSettlementGrace();
    error ConservationViolated();

    // -------------------------------------------------------------------------
    // Events (canonical source for off-chain statistics & VVA crash recovery)
    // -------------------------------------------------------------------------

    event AdminUpdated(address indexed previousAdmin, address indexed newAdmin);
    event VvaUpdated(address indexed previousVva, address indexed newVva);
    event PausedUpdated(bool paused);
    event DefaultSettlementGraceUpdated(uint64 previousGrace, uint64 newGrace);

    event CreditDeposited(address indexed account, uint256 amount, uint256 newBalance);

    event KeySetRegistered(
        bytes16 indexed keyId,
        uint64 denomination,
        uint64 notBefore,
        uint64 expiresAt,
        bytes32 pubKeyHash
    );
    event KeySetStatusUpdated(bytes16 indexed keyId, KeyStatus previousStatus, KeyStatus newStatus);

    event VoucherBatchPurchased(
        bytes32 indexed batchId,
        address indexed buyer,
        bytes16 indexed keyId,
        uint32 count,
        uint64 denomination,
        uint256 totalCost,
        bytes32 commitment
    );

    struct GrantRecoveryMeta {
        bytes16 grantId;
        bytes16 circId;
        uint64 issuedAt;
        uint64 expiresAt;
        uint64 settlementGrace;
        bytes32 issuerPub;
        bytes32 redeemAuthDigest;
    }

    event GrantFunded(
        bytes32 indexed nullifier,
        bytes32 indexed grantHash,
        bytes16 indexed keyId,
        bytes32 nodePub,
        bytes32 redeemPub,
        uint64 maxBytes,
        uint64 pricePerByte,
        uint64 fundedAmount,
        GrantRecoveryMeta recovery
    );

    event ReceiptSettled(
        bytes32 indexed grantHash,
        bytes32 indexed nodePub,
        uint64 seq,
        bytes32 digest,
        uint64 deltaBytes,
        uint64 deltaAmount,
        uint64 totalBytes,
        uint64 totalPackets
    );

    event GrantRefunded(
        bytes32 indexed grantHash,
        bytes32 indexed nullifier,
        address indexed recipient,
        uint64 amount
    );

    event UnusedVoucherRefunded(
        bytes32 indexed nullifier,
        bytes16 indexed keyId,
        address indexed recipient,
        uint64 amount
    );

    // -------------------------------------------------------------------------
    // State Variables
    // -------------------------------------------------------------------------

    address public admin;
    address public vva;
    bool public paused;
    uint64 public defaultSettlementGrace;

    uint256 public totalIssued;
    uint256 public totalAccountsBalance;
    uint256 public totalIssuerReserve;
    uint256 public totalGrantLocked;
    uint256 public totalRelayBalance;
    uint256 public totalStaked;

    mapping(address => uint256) public accounts;
    mapping(bytes16 => KeySet) private _keySets;
    mapping(bytes32 => MintBatch) private _mintBatches;
    mapping(bytes32 => NullifierRecord) private _nullifiers;
    mapping(bytes32 => GrantRecord) internal _grants;
    mapping(bytes32 => uint256) public relayBalances;

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------

    modifier onlyAdmin() virtual {
        if (msg.sender != admin) revert UnauthorizedAdmin();
        _;
    }

    modifier onlyVva() virtual {
        if (msg.sender != vva) revert UnauthorizedVva();
        _;
    }

    modifier whenNotPaused() {
        if (paused) revert Paused();
        _;
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    constructor(address initialAdmin, address initialVva, uint64 initialSettlementGrace) {
        if (initialAdmin == address(0) || initialVva == address(0)) revert ZeroAddress();
        if (initialSettlementGrace > MAX_SETTLEMENT_GRACE) revert InvalidSettlementGrace();

        admin = initialAdmin;
        vva = initialVva;
        defaultSettlementGrace = initialSettlementGrace;

        emit AdminUpdated(address(0), initialAdmin);
        emit VvaUpdated(address(0), initialVva);
        emit DefaultSettlementGraceUpdated(0, initialSettlementGrace);
    }

    // -------------------------------------------------------------------------
    // Governance (onlyAdmin)
    // -------------------------------------------------------------------------

    function setAdmin(address newAdmin) external onlyAdmin {
        if (newAdmin == address(0)) revert ZeroAddress();
        address prev = admin;
        admin = newAdmin;
        emit AdminUpdated(prev, newAdmin);
    }

    function setVva(address newVva) external onlyAdmin {
        if (newVva == address(0)) revert ZeroAddress();
        address prev = vva;
        vva = newVva;
        emit VvaUpdated(prev, newVva);
    }

    function setPaused(bool paused_) external onlyAdmin {
        paused = paused_;
        emit PausedUpdated(paused_);
    }

    function setDefaultSettlementGrace(uint64 newGrace) external onlyAdmin {
        if (newGrace > MAX_SETTLEMENT_GRACE) revert InvalidSettlementGrace();
        uint64 prev = defaultSettlementGrace;
        defaultSettlementGrace = newGrace;
        emit DefaultSettlementGraceUpdated(prev, newGrace);
    }

    /// @notice Credits non-monetary virtual test credits to `account`.
    function depositCredit(address account, uint256 amount) external onlyAdmin {
        _deposit(account, amount);
    }

    function _deposit(address account, uint256 amount) internal {
        if (account == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();

        totalIssued += amount;
        totalAccountsBalance += amount;
        uint256 newBal = accounts[account] + amount;
        accounts[account] = newBal;

        _assertConserved();
        emit CreditDeposited(account, amount, newBal);
    }

    function registerKeySet(
        bytes16 keyId,
        uint64 denomination,
        uint64 notBefore,
        uint64 expiresAt,
        bytes32 pubKeyHash
    ) external onlyAdmin {
        _registerKeySet(keyId, denomination, notBefore, expiresAt, pubKeyHash);
    }

    function retireKeySet(bytes16 keyId) external onlyAdmin {
        KeySet storage ks = _keySets[keyId];
        if (ks.status == KeyStatus.NONE) revert KeySetNotFound();
        if (ks.status != KeyStatus.ACTIVE) revert KeySetNotActive();

        ks.status = KeyStatus.RETIRED;
        emit KeySetStatusUpdated(keyId, KeyStatus.ACTIVE, KeyStatus.RETIRED);
    }

    function rotateKeySet(
        bytes16 oldKeyId,
        bytes16 newKeyId,
        uint64 denomination,
        uint64 notBefore,
        uint64 expiresAt,
        bytes32 pubKeyHash
    ) external onlyAdmin {
        KeySet storage oldKs = _keySets[oldKeyId];
        if (oldKs.status == KeyStatus.NONE) revert KeySetNotFound();
        if (oldKs.status != KeyStatus.ACTIVE) revert KeySetNotActive();

        oldKs.status = KeyStatus.RETIRED;
        emit KeySetStatusUpdated(oldKeyId, KeyStatus.ACTIVE, KeyStatus.RETIRED);

        _registerKeySet(newKeyId, denomination, notBefore, expiresAt, pubKeyHash);
    }

    function revokeKeySet(bytes16 keyId) external onlyAdmin {
        KeySet storage ks = _keySets[keyId];
        if (ks.status == KeyStatus.NONE) revert KeySetNotFound();
        if (ks.status == KeyStatus.REVOKED) revert KeySetRevoked();

        KeyStatus prev = ks.status;
        ks.status = KeyStatus.REVOKED;
        emit KeySetStatusUpdated(keyId, prev, KeyStatus.REVOKED);
    }

    // -------------------------------------------------------------------------
    // User Direct Action: Batch Voucher Purchase
    // -------------------------------------------------------------------------

    /// @notice Atomically debits `msg.sender` for `count` fixed-denomination
    ///         vouchers, credits `keyId`'s issuer reserve, and anchors the ordered
    ///         hash commitment of the `count` independent blinded messages.
    /// @dev Privacy & trust boundary:
    ///      - Only `msg.sender` can spend their own account balance; VVA cannot
    ///        debit unspent user accounts.
    ///      - `commitment` is enforced off-chain by Go VVA during blind-voucher
    ///        issuance (not linked to `nullifier` at redemption time, preserving
    ///        blind-signature unlinkability). On-chain reserveBalance strictly caps
    ///        total redeemable value regardless of issuance behavior.
    function buyVoucherBatch(
        bytes16 keyId,
        uint32 count,
        bytes32 batchId,
        bytes32 commitment
    ) external whenNotPaused returns (uint256 totalCost) {
        if (count == 0 || batchId == bytes32(0) || commitment == bytes32(0)) {
            revert InvalidBatch();
        }
        if (_mintBatches[batchId].buyer != address(0)) revert BatchAlreadyExists();

        KeySet storage ks = _keySets[keyId];
        if (ks.status == KeyStatus.NONE) revert KeySetNotFound();
        if (ks.status == KeyStatus.REVOKED) revert KeySetRevoked();
        if (ks.status != KeyStatus.ACTIVE) revert KeySetNotActive();
        if (block.timestamp < ks.notBefore) revert KeySetNotYetValid();
        if (block.timestamp > ks.expiresAt) revert KeySetExpired();

        totalCost = uint256(count) * uint256(ks.denomination);
        uint256 bal = accounts[msg.sender];
        if (bal < totalCost) revert InsufficientBalance();

        accounts[msg.sender] = bal - totalCost;
        totalAccountsBalance -= totalCost;
        ks.reserveBalance += totalCost;
        totalIssuerReserve += totalCost;

        _mintBatches[batchId] = MintBatch({
            buyer: msg.sender,
            keyId: keyId,
            count: count,
            totalCost: totalCost,
            commitment: commitment
        });

        _assertConserved();
        emit VoucherBatchPurchased(
            batchId,
            msg.sender,
            keyId,
            count,
            ks.denomination,
            totalCost,
            commitment
        );
    }

    // -------------------------------------------------------------------------
    // VVA-Verified Core Ledger Transitions (onlyVva)
    // -------------------------------------------------------------------------

    /// @notice Burns a verified blind-voucher Nullifier and locks its full
    ///         denomination from KeySet reserve into an immutable Grant record.
    function redeemGrant(RedeemParams calldata p) external onlyVva whenNotPaused {
        if (
            p.nullifier == bytes32(0) ||
            p.grantHash == bytes32(0) ||
            p.nodePub == bytes32(0) ||
            p.redeemPub == bytes32(0) ||
            p.issuerPub == bytes32(0) ||
            p.grantId == bytes16(0) ||
            p.circId == bytes16(0) ||
            p.redeemAuthDigest == bytes32(0) ||
            p.maxBytes == 0 ||
            p.pricePerByte == 0 ||
            p.issuedAt == 0 ||
            p.expiresAt <= p.issuedAt
        ) {
            revert InvalidGrantParams();
        }

        KeySet storage ks = _keySets[p.keyId];
        if (ks.status == KeyStatus.NONE) revert KeySetNotFound();
        if (ks.status == KeyStatus.REVOKED) revert KeySetRevoked();
        if (block.timestamp < ks.notBefore) revert KeySetNotYetValid();
        if (block.timestamp > ks.expiresAt) revert KeySetExpired();

        if (_nullifiers[p.nullifier].status != NullifierStatus.UNUSED) {
            revert NullifierAlreadyUsed();
        }
        if (_grants[p.grantHash].exists) revert GrantAlreadyExists();

        if (p.expiresAt <= block.timestamp) revert GrantAlreadyExpired();
        if (p.expiresAt > ks.expiresAt) revert GrantExpiryExceedsKeySet();

        uint64 denom = ks.denomination;
        if (uint256(p.maxBytes) * uint256(p.pricePerByte) > uint256(denom)) {
            revert MaxCostExceedsDenomination();
        }
        if (ks.reserveBalance < uint256(denom)) revert InsufficientReserve();

        uint64 grace = defaultSettlementGrace;

        ks.reserveBalance -= uint256(denom);
        totalIssuerReserve -= uint256(denom);
        totalGrantLocked += uint256(denom);

        _nullifiers[p.nullifier] = NullifierRecord({
            status: NullifierStatus.GRANT,
            grantHash: p.grantHash
        });

        _grants[p.grantHash] = GrantRecord({
            nullifier: p.nullifier,
            nodePub: p.nodePub,
            redeemPub: p.redeemPub,
            lastDigest: bytes32(0),
            keyId: p.keyId,
            fundedAmount: denom,
            lockedBalance: denom,
            maxBytes: p.maxBytes,
            pricePerByte: p.pricePerByte,
            expiresAt: p.expiresAt,
            settlementGrace: grace,
            createdBlock: uint64(block.number),
            lastSeq: 0,
            paidBytes: 0,
            paidPackets: 0,
            refundedTo: address(0),
            refundedAmount: 0,
            refunded: false,
            exists: true
        });

        _assertConserved();
        _emitGrantFunded(p, denom, grace);
    }

    function _emitGrantFunded(RedeemParams calldata p, uint64 denom, uint64 grace) internal {
        emit GrantFunded(
            p.nullifier,
            p.grantHash,
            p.keyId,
            p.nodePub,
            p.redeemPub,
            p.maxBytes,
            p.pricePerByte,
            denom,
            GrantRecoveryMeta({
                grantId: p.grantId,
                circId: p.circId,
                issuedAt: p.issuedAt,
                expiresAt: p.expiresAt,
                settlementGrace: grace,
                issuerPub: p.issuerPub,
                redeemAuthDigest: p.redeemAuthDigest
            })
        );
    }

    /// @notice Settles a VVA-verified dual-signed LinkReceipt incrementally.
    ///         The contract computes `deltaAmount = (cumBytes - paidBytes) * pricePerByte`
    ///         directly from locked Grant terms and never trusts caller-supplied payouts.
    ///         Exact replays of the latest settled receipt return (0, 0, true).
    function settleReceipt(
        bytes32 grantHash,
        uint64 seq,
        bytes32 digest,
        uint64 cumBytes,
        uint64 cumPackets
    )
        external
        onlyVva
        whenNotPaused
        returns (uint64 deltaBytes, uint64 deltaAmount, bool idempotent)
    {
        if (seq == 0 || digest == bytes32(0) || cumBytes == 0 || cumPackets == 0) {
            revert InvalidReceipt();
        }

        GrantRecord storage g = _grants[grantHash];
        if (!g.exists) revert GrantNotFound();
        if (block.timestamp > uint256(g.expiresAt) + uint256(g.settlementGrace)) {
            revert SettlementWindowClosed();
        }

        if (
            g.lastSeq > 0 &&
            seq == g.lastSeq &&
            digest == g.lastDigest &&
            cumBytes == g.paidBytes &&
            cumPackets == g.paidPackets
        ) {
            return (0, 0, true);
        }

        if (g.refunded) revert GrantAlreadyRefunded();
        if (cumBytes > g.maxBytes) revert ExceedsMaxBytes();

        if (g.lastSeq > 0) {
            if (seq == g.lastSeq) revert ConflictingReceipt();
            if (seq < g.lastSeq) revert StaleReceipt();
            if (cumBytes < g.paidBytes || cumPackets < g.paidPackets) {
                revert ReceiptRegression();
            }
            if (cumBytes == g.paidBytes) revert ZeroIncrementalBytes();
        }

        deltaBytes = cumBytes - g.paidBytes;
        uint256 deltaAmt256 = uint256(deltaBytes) * uint256(g.pricePerByte);
        if (deltaAmt256 > uint256(g.lockedBalance)) revert InsufficientGrantLocked();
        deltaAmount = uint64(deltaAmt256);

        g.lockedBalance -= deltaAmount;
        g.paidBytes = cumBytes;
        g.paidPackets = cumPackets;
        g.lastSeq = seq;
        g.lastDigest = digest;

        totalGrantLocked -= uint256(deltaAmount);
        relayBalances[g.nodePub] += uint256(deltaAmount);
        totalRelayBalance += uint256(deltaAmount);

        _assertConserved();
        emit ReceiptSettled(
            grantHash,
            g.nodePub,
            seq,
            digest,
            deltaBytes,
            deltaAmount,
            cumBytes,
            cumPackets
        );
        return (deltaBytes, deltaAmount, false);
    }

    /// @notice Refunds the remaining unused locked balance of a Grant strictly
    ///         after `expiresAt + settlementGrace` to the Ed25519-authorized recipient.
    function claimGrantRefund(
        bytes32 grantHash,
        address recipient
    ) external onlyVva whenNotPaused returns (uint64 refundedAmount) {
        return _refund(grantHash, recipient);
    }

    function _refund(bytes32 grantHash, address recipient) internal returns (uint64 refundedAmount) {
        if (recipient == address(0)) revert ZeroAddress();

        GrantRecord storage g = _grants[grantHash];
        if (!g.exists) revert GrantNotFound();
        if (g.refunded) revert GrantAlreadyRefunded();
        if (block.timestamp <= uint256(g.expiresAt) + uint256(g.settlementGrace)) {
            revert RefundTooEarly();
        }

        refundedAmount = g.lockedBalance;
        g.lockedBalance = 0;
        g.refunded = true;
        g.refundedAmount = refundedAmount;
        g.refundedTo = recipient;

        if (refundedAmount > 0) {
            totalGrantLocked -= uint256(refundedAmount);
            accounts[recipient] += uint256(refundedAmount);
            totalAccountsBalance += uint256(refundedAmount);
        }

        _assertConserved();
        emit GrantRefunded(grantHash, g.nullifier, recipient, refundedAmount);
    }

    /// @notice Burns an unredeemed voucher Nullifier and returns its denomination
    ///         from KeySet reserve to `recipient`. Allowed for ACTIVE, RETIRED, and
    ///         expired KeySets, but rejected for REVOKED KeySets.
    function refundUnusedVoucher(
        bytes32 nullifier,
        bytes16 keyId,
        address recipient
    ) external onlyVva whenNotPaused returns (uint64 refundedAmount) {
        if (nullifier == bytes32(0)) revert InvalidNullifier();
        if (recipient == address(0)) revert ZeroAddress();

        KeySet storage ks = _keySets[keyId];
        if (ks.status == KeyStatus.NONE) revert KeySetNotFound();
        if (ks.status == KeyStatus.REVOKED) revert KeySetRevoked();
        if (_nullifiers[nullifier].status != NullifierStatus.UNUSED) {
            revert NullifierAlreadyUsed();
        }

        refundedAmount = ks.denomination;
        if (ks.reserveBalance < uint256(refundedAmount)) revert InsufficientReserve();

        ks.reserveBalance -= uint256(refundedAmount);
        totalIssuerReserve -= uint256(refundedAmount);

        _nullifiers[nullifier] = NullifierRecord({
            status: NullifierStatus.REFUNDED,
            grantHash: bytes32(0)
        });

        accounts[recipient] += uint256(refundedAmount);
        totalAccountsBalance += uint256(refundedAmount);

        _assertConserved();
        emit UnusedVoucherRefunded(nullifier, keyId, recipient, refundedAmount);
    }

    // -------------------------------------------------------------------------
    // Read-Only Views (Relay Verification, VVA Recovery, Conservation Audit)
    // -------------------------------------------------------------------------

    function getKeySet(bytes16 keyId) external view returns (KeySet memory) {
        return _keySets[keyId];
    }

    function getMintBatch(bytes32 batchId) external view returns (MintBatch memory) {
        return _mintBatches[batchId];
    }

    function getNullifier(bytes32 nullifier) external view returns (NullifierRecord memory) {
        return _nullifiers[nullifier];
    }

    function getGrant(bytes32 grantHash) external view returns (GrantRecord memory) {
        return _grants[grantHash];
    }

    /// @notice Lookup helper for stateless VVA recovery & idempotent redemption.
    function getGrantByNullifier(
        bytes32 nullifier
    )
        external
        view
        returns (NullifierStatus status, bytes32 grantHash, GrantRecord memory grant)
    {
        NullifierRecord storage nr = _nullifiers[nullifier];
        status = nr.status;
        grantHash = nr.grantHash;
        if (status == NullifierStatus.GRANT) {
            grant = _grants[grantHash];
        }
    }

    /// @notice Read-only helper for relays to verify authoritative on-chain Grant
    ///         funding before accepting traffic on a new LinkGrant.
    function verifyGrantBacking(
        bytes32 grantHash,
        bytes32 expectedNullifier,
        bytes32 expectedNodePub,
        uint64 expectedMaxBytes,
        uint64 expectedPricePerByte,
        uint64 expectedExpiresAt
    ) external view returns (bool valid, uint64 lockedBalance, uint64 settlementGrace) {
        GrantRecord storage g = _grants[grantHash];
        if (!g.exists || g.refunded) {
            return (false, 0, 0);
        }
        bool matches = g.nullifier == expectedNullifier &&
            g.nodePub == expectedNodePub &&
            g.maxBytes == expectedMaxBytes &&
            g.pricePerByte == expectedPricePerByte &&
            g.expiresAt == expectedExpiresAt &&
            uint256(g.fundedAmount) >= uint256(expectedMaxBytes) * uint256(expectedPricePerByte) &&
            block.timestamp <= uint256(g.expiresAt) + uint256(g.settlementGrace);
        return (matches, g.lockedBalance, g.settlementGrace);
    }

    function conservationStatus()
        external
        view
        returns (
            bool conserved,
            uint256 issued,
            uint256 accountsTotal,
            uint256 reserveTotal,
            uint256 grantLockedTotal,
            uint256 relayTotal
        )
    {
        issued = totalIssued;
        accountsTotal = totalAccountsBalance;
        reserveTotal = totalIssuerReserve;
        grantLockedTotal = totalGrantLocked;
        relayTotal = totalRelayBalance;
        conserved =
            accountsTotal + reserveTotal + grantLockedTotal + relayTotal + totalStaked == issued;
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _registerKeySet(
        bytes16 keyId,
        uint64 denomination,
        uint64 notBefore,
        uint64 expiresAt,
        bytes32 pubKeyHash
    ) internal {
        if (keyId == bytes16(0)) revert InvalidKeyId();
        if (denomination == 0 || notBefore == 0 || expiresAt <= notBefore || expiresAt <= block.timestamp) {
            revert InvalidKeySet();
        }
        if (_keySets[keyId].status != KeyStatus.NONE) revert KeySetAlreadyExists();

        _keySets[keyId] = KeySet({
            denomination: denomination,
            notBefore: notBefore,
            expiresAt: expiresAt,
            status: KeyStatus.ACTIVE,
            pubKeyHash: pubKeyHash,
            reserveBalance: 0
        });

        emit KeySetRegistered(keyId, denomination, notBefore, expiresAt, pubKeyHash);
    }

    function _assertConserved() internal view {
        if (
            totalAccountsBalance +
                totalIssuerReserve +
                totalGrantLocked +
                totalRelayBalance + totalStaked !=
            totalIssued
        ) {
            revert ConservationViolated();
        }
    }
}
