// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.26;
interface IAuthenticator {
    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32 id);
    function authenticateTransaction(bytes calldata data) external view returns (bytes32 id);
}
interface IKeystore {
    event SignerAdded(address indexed account, bytes32 indexed id, address indexed authenticator, bytes12 config);
    event SignerRemoved(address indexed account, bytes32 indexed id, address indexed authenticator, bytes12 config);

    error InvalidKey(address authenticator, bytes32 id);
    error DuplicateSigner(bytes32 id);
    error UnknownSigner(bytes32 id);
    error NoFullKey();

    function authenticate(address account, bytes32 hash, bytes calldata auth)
        external
        view
        returns (bytes32 id, bytes12 config);
    function authenticateTransaction(address account, bytes calldata auth)
        external
        view
        returns (bytes32 id, bytes12 config);
    function signer(address account, bytes32 id) external view returns (bytes12 config, address authenticator);
    function signerCount(address account) external view returns (uint256 all, uint256 full);

    function addSigner(bytes32 id, bytes12 config, address authenticator) external;
    function removeSigner(bytes32 id) external;
}
contract Keystore is IKeystore {
    /// One slot: the config in the high 12 bytes, the authenticator in the low 20.
    struct Row {
        address authenticator;
        bytes12 config;
    }

    /// One slot: the number of full keys in the high 16 bytes, the number of all rows in the low 16.
    struct Count {
        uint128 all;
        uint128 full;
    }

    /// The account is the last key of every mapping, so every slot is keccak256(account || x).
    /// Validation does not read the counts.
    mapping(address account => Count) private _counts;
    /// Not used. It keeps the rows at mapping slot 2.
    uint256 private _unused;
    mapping(bytes32 id => mapping(address account => Row)) private _rows;

    function authenticate(address account, bytes32 hash, bytes calldata auth)
        external
        view
        returns (bytes32 id, bytes12 config)
    {
        // EIP-8141 reads a zero message as the hash of the current transaction, so a zero hash is refused here.
        if (hash == 0 || auth.length < 20) return (0, 0);
        return _lookUp(account, auth, abi.encodeCall(IAuthenticator.authenticate, (hash, auth[20:])));
    }

    function authenticateTransaction(address account, bytes calldata auth)
        external
        view
        returns (bytes32 id, bytes12 config)
    {
        if (auth.length < 20) return (0, 0);
        return _lookUp(account, auth, abi.encodeCall(IAuthenticator.authenticateTransaction, (auth[20:])));
    }

    function signer(address account, bytes32 id) external view returns (bytes12 config, address authenticator) {
        Row storage row = _rows[id][account];
        return (row.config, row.authenticator);
    }

    function signerCount(address account) external view returns (uint256 all, uint256 full) {
        Count storage count = _counts[account];
        return (count.all, count.full);
    }

    function addSigner(bytes32 id, bytes12 config, address authenticator) external {
        require(id != 0 && authenticator != address(0), InvalidKey(authenticator, id));
        Row storage row = _rows[id][msg.sender];
        require(row.authenticator == address(0), DuplicateSigner(id));
        Count storage count = _counts[msg.sender];
        if (config == 0) {
            ++count.full;
        } else {
            // The first row of an account is a full key.
            require(count.full != 0, NoFullKey());
        }
        ++count.all;
        row.authenticator = authenticator;
        row.config = config;
        emit SignerAdded(msg.sender, id, authenticator, config);
    }

    function removeSigner(bytes32 id) external {
        Row storage row = _rows[id][msg.sender];
        (address authenticator, bytes12 config) = (row.authenticator, row.config);
        require(authenticator != address(0), UnknownSigner(id));
        Count storage count = _counts[msg.sender];
        if (config == 0) {
            // The last full key stays.
            require(count.full > 1, NoFullKey());
            --count.full;
        }
        --count.all;
        delete _rows[id][msg.sender];
        emit SignerRemoved(msg.sender, id, authenticator, config);
    }

    /// Asks the authenticator that `auth` names for the id of the key, and reads the account's row for it.
    function _lookUp(address account, bytes calldata auth, bytes memory question)
        private
        view
        returns (bytes32 id, bytes12 config)
    {
        address authenticator = address(bytes20(auth[:20]));
        id = _word(authenticator, question);
        Row storage row = _rows[id][account];
        // The authenticator vouches only for the rows that name it.
        if (id == 0 || row.authenticator != authenticator) return (0, 0);
        config = row.config;
    }

    /// The one word that a static call answers. Zero if the call fails or answers anything else.
    /// Only the first word of an answer is copied, so a long answer costs the Keystore nothing.
    function _word(address target, bytes memory input) private view returns (bytes32 word) {
        assembly ("memory-safe") {
            // A gas limit above what is left gives the call all but one 64th of the gas.
            let ok := staticcall(not(0), target, add(input, 0x20), mload(input), 0, 0x20)
            if and(ok, eq(returndatasize(), 0x20)) { word := mload(0) }
        }
    }
}

/// Test authenticator: data = owner (20), proven by a proof frame, or owner (20) || r || s || v.
contract SecpAuthenticator is IAuthenticator {
    function _proven(address o, bytes32 m) private view returns (bool) {
        (bool ok, bytes memory a) = address(0xC1A1).staticcall{gas: 5000}(abi.encodePacked(address(0x81a1), uint8(32), uint8(32), uint256(uint160(o)), m));
        return ok && a.length == 32 && uint256(bytes32(a)) == 1;
    }
    function authenticate(bytes32 h, bytes calldata d) external view returns (bytes32) {
        address o = address(bytes20(d[:20]));
        bool ok = d.length == 20 ? _proven(o, h) : d.length == 85 && o != address(0) && ecrecover(h, uint8(d[84]), bytes32(d[20:52]), bytes32(d[52:84])) == o;
        return ok ? keccak256(d[:20]) : bytes32(0);
    }
    function authenticateTransaction(bytes calldata d) external view returns (bytes32) {
        return d.length == 20 && _proven(address(bytes20(d)), 0) ? keccak256(d) : bytes32(0);
    }
}
/// A token whose permit accepts only ecRecover. BOUND: the chain ID is in the domain, as in DAI and UNI.
contract Token {
    mapping(address => uint256) public balanceOf;
    mapping(address => uint256) public nonces;
    mapping(address => mapping(address => uint256)) public allowance;
    uint256 public BOUND; // slot 3, set in genesis: 1 puts the chain ID in the domain
    function digest(address o, address s, uint256 v, uint256 n) public view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", keccak256(abi.encode("token", BOUND * block.chainid, address(this))), keccak256(abi.encode("Permit", o, s, v, n))));
    }
    function permit(address o, address s, uint256 a, uint8 v, bytes32 r, bytes32 t) external {
        address got = ecrecover(digest(o, s, a, nonces[o]++), v, r, t);
        require(got != address(0) && got == o, "bad permit");
        allowance[o][s] = a;
    }
    function transferFrom(address o, address d, uint256 a) external { allowance[o][msg.sender] -= a; balanceOf[o] -= a; balanceOf[d] += a; }
}
/// Anyone's relay: makes each call and logs (success, returndata) without reverting.
contract Relay {
    event Did(uint256 i, bool ok, bytes ret);
    function go(address[] calldata to, bytes[] calldata data) external {
        for (uint256 i; i < to.length; i++) { (bool ok, bytes memory r) = to[i].call(data[i]); emit Did(i, ok, r); }
    }
}
