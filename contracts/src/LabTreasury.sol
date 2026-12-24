// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {DVPNVoucherTreasury} from "./DVPNVoucherTreasury.sol";

/// Local Anvil only. admin() and vva() identify transaction couriers, never authorities.
/// No upgrade key. Owners and service signers are separate immutable sets.
contract LabTreasury is DVPNVoucherTreasury {
    struct Genesis {
        address[3] owners;
        address[3] validators;
        address[5] operators;
        address buyer;
        uint64 budget;
        bytes16 keyId;
        uint64 denom;
        uint64 start;
        uint64 end;
        bytes32 keyHash;
        bytes32 session;
    }

    struct Relay {
        address owner;
        bytes32 descriptor;
        uint64 stake;
        uint64 exiting;
        uint64 release;
    }

    struct Signature {
        uint8 v;
        bytes32 r;
        bytes32 s;
    }

    uint64 public constant MIN_STAKE = 1000;
    uint64 public constant COOLDOWN = 10;
    bytes32 public immutable domain;
    address[3] public owners;
    address[3] public validators;
    uint64 public nonce;
    mapping(bytes32 => address) public firstVote;
    mapping(bytes32 => Relay) public relays;
    mapping(bytes32 => bytes16) public refundCommitment;
    mapping(bytes32 => bool) public processed;

    error InvalidCommittee();
    error InvalidVote();
    error InvalidProof();
    error InvalidRelay();
    error Locked();
    event Committee(address[3] owners, address[3] validators);
    event Vote(bytes32 indexed proposal, address indexed owner, uint64 indexed nonce, bytes action);
    event Verified(bytes32 indexed digest, address indexed a, address indexed b);
    event Registered(bytes32 indexed node, address indexed owner, bytes32 descriptor);
    event Staked(bytes32 indexed node, uint64 amount);
    event ExitRequested(bytes32 indexed node, uint64 release);
    event Released(bytes32 indexed node, uint64 amount);
    event Collected(bytes32 indexed node, uint256 amount);

    function SCOPE() public pure override returns (string memory) {
        return "dvpn-sim/local/committee/v2";
    }

    constructor(Genesis memory g, address courier, address publisher, uint64 grace)
        DVPNVoucherTreasury(courier, publisher, grace)
    {
        if (block.chainid != 31337 || g.session == 0) revert InvalidCommittee();
        owners = g.owners;
        validators = g.validators;
        for (uint256 i; i < 3; i++) {
            if (owners[i] == address(0) || validators[i] == address(0)) revert InvalidCommittee();
            for (uint256 j; j < 3; j++) {
                if (
                    owners[i] == validators[j] || (i != j && (owners[i] == owners[j] || validators[i] == validators[j]))
                ) {
                    revert InvalidCommittee();
                }
            }
        }
        domain = keccak256(abi.encode("dvpn/service/v2", block.chainid, address(this), g.session));
        emit Committee(owners, validators);
        _registerKeySet(g.keyId, g.denom, g.start, g.end, g.keyHash);
        _deposit(g.buyer, g.budget);
        for (uint256 i; i < 5; i++) {
            _deposit(g.operators[i], 2000);
        }
    }

    modifier onlyAdmin() override {
        if (msg.sender != address(this)) revert UnauthorizedAdmin();
        _;
    }
    modifier onlyVva() override {
        if (msg.sender != address(this)) revert UnauthorizedVva();
        _;
    }

    function _member(address[3] storage group, address who) private view returns (bool) {
        return who == group[0] || who == group[1] || who == group[2];
    }

    /// Two independently signed transactions over exactly the same action and generation.
    function vote(uint64 generation, bytes calldata action) external {
        if (!_member(owners, msg.sender) || generation != nonce) revert InvalidVote();
        bytes4 op = bytes4(action);
        if (
            op != this.depositCredit.selector && op != this.setPaused.selector
                && op != this.setDefaultSettlementGrace.selector && op != this.registerKeySet.selector
                && op != this.retireKeySet.selector && op != this.rotateKeySet.selector
                && op != this.revokeKeySet.selector
        ) revert InvalidVote();
        bytes32 id = keccak256(abi.encode(domain, generation, action));
        address a = firstVote[id];
        if (a == msg.sender) revert InvalidVote();
        emit Vote(id, msg.sender, generation, action);
        if (a == address(0)) {
            firstVote[id] = msg.sender;
            return;
        }
        nonce++;
        delete firstVote[id];
        _apply(action);
    }

    function _apply(bytes calldata action) private {
        (bool ok, bytes memory result) = address(this).call(action);
        if (!ok) assembly { revert(add(result, 32), mload(result)) }
    }

    /// Signatures cover the entire original ABI call. A spent nullifier or a
    /// settled cumulative receipt can never be made payable a second time.
    function attest(bytes calldata action, bytes16 commitment, Signature[2] calldata signatures) external {
        bytes32 digest = keccak256(abi.encode(domain, keccak256(action), commitment));
        if (processed[digest]) revert InvalidProof();
        address a = _recover(digest, signatures[0]);
        address b = _recover(digest, signatures[1]);
        if (a == b || !_member(validators, a) || !_member(validators, b)) revert InvalidProof();
        processed[digest] = true;
        emit Verified(digest, a, b);
        bytes4 op = bytes4(action);
        if (op == this.redeemGrant.selector) {
            RedeemParams memory p = abi.decode(action[4:], (RedeemParams));
            Relay storage r = relays[p.nodePub];
            if (r.stake < MIN_STAKE || r.exiting != 0 || commitment == 0) revert InvalidRelay();
            uint64 deadline = p.expiresAt + defaultSettlementGrace;
            if (deadline > r.release) r.release = deadline;
            refundCommitment[p.grantHash] = commitment;
        } else if ((op != this.settleReceipt.selector && op != this.refundUnusedVoucher.selector) || commitment != 0) {
            revert InvalidProof();
        }
        _apply(action);
    }

    function _recover(bytes32 digest, Signature calldata sig) private pure returns (address) {
        return ecrecover(digest, sig.v, sig.r, sig.s);
    }

    /// The 16-byte blind-signed salt commits to a distinct refund account and
    /// a per-voucher secret. No buyer or common refund address at redemption.
    function refundExpired(bytes32 grant, bytes32 opening) external returns (uint64) {
        if (bytes16(keccak256(abi.encodePacked("dvpn/refund/v2", msg.sender, opening))) != refundCommitment[grant]) {
            revert InvalidProof();
        }
        return _refund(grant, msg.sender);
    }

    function register(bytes32 node, bytes32 descriptor) external whenNotPaused {
        if (node == 0 || descriptor == 0 || relays[node].owner != address(0)) revert InvalidRelay();
        relays[node] = Relay(msg.sender, descriptor, 0, 0, 0);
        emit Registered(node, msg.sender, descriptor);
    }

    function stake(bytes32 node, uint64 amount) external whenNotPaused {
        Relay storage r = _owned(node);
        if (amount == 0 || r.exiting != 0 || accounts[msg.sender] < amount) revert InvalidRelay();
        accounts[msg.sender] -= amount;
        totalAccountsBalance -= amount;
        totalStaked += amount;
        r.stake += amount;
        _assertConserved();
        emit Staked(node, amount);
    }

    function exit(bytes32 node) external {
        Relay storage r = _owned(node);
        if (r.exiting != 0) revert InvalidRelay();
        r.exiting = uint64(block.timestamp);
        if (r.release < r.exiting + COOLDOWN) r.release = r.exiting + COOLDOWN;
        emit ExitRequested(node, r.release);
    }

    function unlock(bytes32 node) external {
        Relay storage r = _owned(node);
        if (r.exiting == 0 || block.timestamp <= r.release || r.stake == 0) revert Locked();
        uint64 amount = r.stake;
        r.stake = 0;
        totalStaked -= amount;
        accounts[msg.sender] += amount;
        totalAccountsBalance += amount;
        _assertConserved();
        emit Released(node, amount);
    }

    function collect(bytes32 node) external {
        _owned(node);
        uint256 amount = relayBalances[node];
        if (amount == 0) revert ZeroAmount();
        relayBalances[node] = 0;
        totalRelayBalance -= amount;
        accounts[msg.sender] += amount;
        totalAccountsBalance += amount;
        _assertConserved();
        emit Collected(node, amount);
    }

    function _owned(bytes32 node) private view returns (Relay storage r) {
        r = relays[node];
        if (r.owner != msg.sender) revert InvalidRelay();
    }
}
