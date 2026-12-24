// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Registry and quote commitments for virtual test credits. No custody.
/// @dev First registration reserves a key. Clients must verify the Ed25519
/// quote off chain before accepting the operator's claims about a relay.
contract DVPNRelayMarket {
    uint8 public constant NORMAL = 1;
    uint8 public constant WATCH = 2;
    uint8 public constant RESTRICTED = 3;
    uint8 public constant DEREGISTERED = 4;

    struct RelayRecord {
        address operator;
        bytes32 nodePub;
        bytes32 x25519Pub;
        bytes32 asIdHash;
        uint8 tier;
        uint64 virtualStake;
        uint64 maxPaths;
        uint64 maxBytes;
        uint64 pricePerByte;
        uint64 quoteValidUntil;
        uint64 quoteNonce;
        bytes32 quoteHash;
        uint8 status;
        bool online;
        uint64 registeredAt;
        uint64 updatedAt;
    }

    error UnauthorizedAdmin();
    error UnauthorizedOperator();
    error Paused();
    error InvalidIdentity();
    error NodeAlreadyRegistered();
    error TransportKeyInUse();
    error InvalidCapacity();
    error InvalidTier();
    error InsufficientStake();
    error RelayInactive();
    error InvalidQuote();
    error StaleNonce();
    error InvalidStatus();
    error InvalidIndex();

    event RelayRegistered(bytes32 indexed nodePub, address indexed operator, bytes32 indexed x25519Pub);
    event RelayQuoteUpdated(
        bytes32 indexed nodePub, uint64 nonce, bytes32 quoteHash, uint64 pricePerByte, uint64 validUntil
    );
    event RelayOnlineUpdated(bytes32 indexed nodePub, bool online);
    event RelayStatusUpdated(bytes32 indexed nodePub, uint8 previousStatus, uint8 newStatus, bytes32 evidenceHash);
    event RelayX25519Rotated(bytes32 indexed nodePub, bytes32 oldKey, bytes32 newKey);
    event RelayDeregistered(bytes32 indexed nodePub, address indexed caller);
    event PausedUpdated(bool paused);
    event MinStakeUpdated(uint64 previous, uint64 current);

    address public immutable admin;
    uint64 public minStake;
    bool public paused;
    // Counts non-deregistered records, independent of admission and liveness.
    uint256 public activeRelayCount;
    mapping(bytes32 => RelayRecord) private _relays;
    mapping(bytes32 => bytes32) public x25519ToNodePub;
    bytes32[] private _relayKeys;

    constructor(address initialAdmin, uint64 initialMinStake) {
        if (initialAdmin == address(0)) revert InvalidIdentity();
        admin = initialAdmin;
        minStake = initialMinStake;
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert UnauthorizedAdmin();
        _;
    }

    modifier whenNotPaused() {
        if (paused) revert Paused();
        _;
    }

    function setPaused(bool value) external onlyAdmin {
        paused = value;
        emit PausedUpdated(value);
    }

    function setMinStake(uint64 value) external onlyAdmin {
        emit MinStakeUpdated(minStake, value);
        minStake = value;
    }

    function registerRelay(
        bytes32 nodePub,
        bytes32 x25519Pub,
        bytes32 asIdHash,
        uint8 tier,
        uint64 virtualStake,
        uint64 maxPaths,
        uint64 maxBytes
    ) external whenNotPaused {
        if (nodePub == 0 || asIdHash == 0) revert InvalidIdentity();
        RelayRecord storage r = _relays[nodePub];
        if (r.operator != address(0)) revert NodeAlreadyRegistered();
        _checkFreeKey(x25519Pub);
        if (tier > 2) revert InvalidTier();
        if (virtualStake == 0 || virtualStake < minStake) revert InsufficientStake();
        _checkCapacity(maxPaths, maxBytes);

        r.operator = msg.sender;
        r.nodePub = nodePub;
        r.x25519Pub = x25519Pub;
        r.asIdHash = asIdHash;
        r.tier = tier;
        r.virtualStake = virtualStake;
        r.maxPaths = maxPaths;
        r.maxBytes = maxBytes;
        r.status = NORMAL;
        r.registeredAt = uint64(block.timestamp);
        r.updatedAt = r.registeredAt;
        _relayKeys.push(nodePub);
        x25519ToNodePub[x25519Pub] = nodePub;
        ++activeRelayCount;
        emit RelayRegistered(nodePub, msg.sender, x25519Pub);
    }

    function updateQuote(
        bytes32 nodePub,
        uint64 pricePerByte,
        uint64 maxPaths,
        uint64 maxBytes,
        uint64 validUntil,
        uint64 nonce,
        bytes32 quoteHash
    ) external whenNotPaused {
        RelayRecord storage r = _owned(nodePub);
        _checkCapacity(maxPaths, maxBytes);
        if (pricePerByte == 0 || validUntil <= block.timestamp || quoteHash == 0) revert InvalidQuote();
        if (nonce <= r.quoteNonce) revert StaleNonce();
        r.pricePerByte = pricePerByte;
        r.maxPaths = maxPaths;
        r.maxBytes = maxBytes;
        r.quoteValidUntil = validUntil;
        r.quoteNonce = nonce;
        r.quoteHash = quoteHash;
        r.updatedAt = uint64(block.timestamp);
        emit RelayQuoteUpdated(nodePub, nonce, quoteHash, pricePerByte, validUntil);
    }

    function setRelayOnline(bytes32 nodePub, bool online) external {
        RelayRecord storage r = _owned(nodePub);
        if (online && paused) revert Paused();
        if (online && r.status == RESTRICTED) revert InvalidStatus();
        r.online = online;
        r.updatedAt = uint64(block.timestamp);
        emit RelayOnlineUpdated(nodePub, online);
    }

    function rotateX25519Key(bytes32 nodePub, bytes32 newX25519Pub) external whenNotPaused {
        RelayRecord storage r = _owned(nodePub);
        _checkFreeKey(newX25519Pub);
        bytes32 old = r.x25519Pub;
        delete x25519ToNodePub[old];
        x25519ToNodePub[newX25519Pub] = nodePub;
        r.x25519Pub = newX25519Pub;
        r.updatedAt = uint64(block.timestamp);
        emit RelayX25519Rotated(nodePub, old, newX25519Pub);
    }

    function setRelayStatus(bytes32 nodePub, uint8 newStatus, bytes32 evidenceHash) external onlyAdmin {
        RelayRecord storage r = _active(nodePub);
        if (newStatus < NORMAL || newStatus > RESTRICTED) revert InvalidStatus();
        emit RelayStatusUpdated(nodePub, r.status, newStatus, evidenceHash);
        r.status = newStatus;
        r.updatedAt = uint64(block.timestamp);
    }

    function deregisterRelay(bytes32 nodePub) external {
        RelayRecord storage r = _active(nodePub);
        if (msg.sender != r.operator && msg.sender != admin) revert UnauthorizedOperator();
        delete x25519ToNodePub[r.x25519Pub];
        r.status = DEREGISTERED;
        r.online = false;
        r.updatedAt = uint64(block.timestamp);
        --activeRelayCount;
        emit RelayDeregistered(nodePub, msg.sender);
    }

    function getRelay(bytes32 nodePub) external view returns (RelayRecord memory) {
        return _relays[nodePub];
    }

    function relayCount() external view returns (uint256) {
        return _relayKeys.length;
    }

    function relayKeyAt(uint256 index) external view returns (bytes32) {
        if (index >= _relayKeys.length) revert InvalidIndex();
        return _relayKeys[index];
    }

    function _active(bytes32 nodePub) private view returns (RelayRecord storage r) {
        r = _relays[nodePub];
        if (r.status == 0 || r.status == DEREGISTERED) revert RelayInactive();
    }

    function _owned(bytes32 nodePub) private view returns (RelayRecord storage r) {
        r = _active(nodePub);
        if (r.operator != msg.sender) revert UnauthorizedOperator();
    }

    function _checkFreeKey(bytes32 key) private view {
        if (key == 0) revert InvalidIdentity();
        if (x25519ToNodePub[key] != 0) revert TransportKeyInUse();
    }

    function _checkCapacity(uint64 paths, uint64 size) private pure {
        // RelayDirectory v1 encodes MaxPaths in a single uint32.
        if (paths == 0 || paths > type(uint32).max || size == 0) revert InvalidCapacity();
    }
}
