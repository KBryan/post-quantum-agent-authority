// Automatically generated with Reach 0.1.22
pragma abicoder v2;
pragma solidity ^0.8.26;

/**
 * @dev Interface of the ERC20 standard as defined in the EIP.
 */
interface IERC20 {
    /**
     * @dev Returns the amount of tokens in existence.
     */
    function totalSupply() external view returns (uint256);

    /**
     * @dev Returns the amount of tokens owned by `account`.
     */
    function balanceOf(address account) external view returns (uint256);

    /**
     * @dev Moves `amount` tokens from the caller's account to `to`.
     *
     * Returns a boolean value indicating whether the operation succeeded.
     *
     * Emits a {Transfer} event.
     */
    function transfer(address to, uint256 amount) external returns (bool);

    /**
     * @dev Returns the remaining number of tokens that `spender` will be
     * allowed to spend on behalf of `owner` through {transferFrom}. This is
     * zero by default.
     *
     * This value changes when {approve} or {transferFrom} are called.
     */
    function allowance(address owner, address spender) external view returns (uint256);

    /**
     * @dev Sets `amount` as the allowance of `spender` over the caller's tokens.
     *
     * Returns a boolean value indicating whether the operation succeeded.
     *
     * IMPORTANT: Beware that changing an allowance with this method brings the risk
     * that someone may use both the old and the new allowance by unfortunate
     * transaction ordering. One possible solution to mitigate this race
     * condition is to first reduce the spender's allowance to 0 and set the
     * desired value afterwards:
     * https://github.com/ethereum/EIPs/issues/20#issuecomment-263524729
     *
     * Emits an {Approval} event.
     */
    function approve(address spender, uint256 amount) external returns (bool);

    /**
     * @dev Moves `amount` tokens from `from` to `to` using the
     * allowance mechanism. `amount` is then deducted from the caller's
     * allowance.
     *
     * Returns a boolean value indicating whether the operation succeeded.
     *
     * Emits a {Transfer} event.
     */
    function transferFrom(
        address from,
        address to,
        uint256 amount
    ) external returns (bool);

    /**
     * @dev Emitted when `value` tokens are moved from one account (`from`) to
     * another (`to`).
     *
     * Note that `value` may be zero.
     */
    event Transfer(address indexed from, address indexed to, uint256 value);

    /**
     * @dev Emitted when the allowance of a `spender` for an `owner` is set by
     * a call to {approve}. `value` is the new allowance.
     */
    event Approval(address indexed owner, address indexed spender, uint256 value);
}

/**
 * @dev Interface for the optional metadata functions from the ERC20 standard.
 *
 * _Available since v4.1._
 */
interface IERC20Metadata is IERC20 {
    /**
     * @dev Returns the name of the token.
     */
    function name() external view returns (string memory);

    /**
     * @dev Returns the symbol of the token.
     */
    function symbol() external view returns (string memory);

    /**
     * @dev Returns the decimals places of the token.
     */
    function decimals() external view returns (uint8);
}

/**
 * @dev Provides information about the current execution context, including the
 * sender of the transaction and its data. While these are generally available
 * via msg.sender and msg.data, they should not be accessed in such a direct
 * manner, since when dealing with meta-transactions the account sending and
 * paying for execution may not be the actual sender (as far as an application
 * is concerned).
 *
 * This contract is only required for intermediate, library-like contracts.
 */
abstract contract Context {
    function _msgSender() internal view virtual returns (address) {
        return msg.sender;
    }

    function _msgData() internal view virtual returns (bytes calldata) {
        return msg.data;
    }
}

/**
 * @dev Implementation of the {IERC20} interface.
 *
 * This implementation is agnostic to the way tokens are created. This means
 * that a supply mechanism has to be added in a derived contract using {_mint}.
 * For a generic mechanism see {ERC20PresetMinterPauser}.
 *
 * TIP: For a detailed writeup see our guide
 * https://forum.zeppelin.solutions/t/how-to-implement-erc20-supply-mechanisms/226[How
 * to implement supply mechanisms].
 *
 * We have followed general OpenZeppelin Contracts guidelines: functions revert
 * instead returning `false` on failure. This behavior is nonetheless
 * conventional and does not conflict with the expectations of ERC20
 * applications.
 *
 * Additionally, an {Approval} event is emitted on calls to {transferFrom}.
 * This allows applications to reconstruct the allowance for all accounts just
 * by listening to said events. Other implementations of the EIP may not emit
 * these events, as it isn't required by the specification.
 *
 * Finally, the non-standard {decreaseAllowance} and {increaseAllowance}
 * functions have been added to mitigate the well-known issues around setting
 * allowances. See {IERC20-approve}.
 */
contract ERC20 is Context, IERC20, IERC20Metadata {
    mapping(address => uint256) private _balances;

    mapping(address => mapping(address => uint256)) private _allowances;

    uint256 private _totalSupply;

    string private _name;
    string private _symbol;

    /**
     * @dev Sets the values for {name} and {symbol}.
     *
     * The default value of {decimals} is 18. To select a different value for
     * {decimals} you should overload it.
     *
     * All two of these values are immutable: they can only be set once during
     * construction.
     */
    constructor(string memory name_, string memory symbol_) {
        _name = name_;
        _symbol = symbol_;
    }

    /**
     * @dev Returns the name of the token.
     */
    function name() public view virtual override returns (string memory) {
        return _name;
    }

    /**
     * @dev Returns the symbol of the token, usually a shorter version of the
     * name.
     */
    function symbol() public view virtual override returns (string memory) {
        return _symbol;
    }

    /**
     * @dev Returns the number of decimals used to get its user representation.
     * For example, if `decimals` equals `2`, a balance of `505` tokens should
     * be displayed to a user as `5.05` (`505 / 10 ** 2`).
     *
     * Tokens usually opt for a value of 18, imitating the relationship between
     * Ether and Wei. This is the value {ERC20} uses, unless this function is
     * overridden;
     *
     * NOTE: This information is only used for _display_ purposes: it in
     * no way affects any of the arithmetic of the contract, including
     * {IERC20-balanceOf} and {IERC20-transfer}.
     */
    function decimals() public view virtual override returns (uint8) {
        return 18;
    }

    /**
     * @dev See {IERC20-totalSupply}.
     */
    function totalSupply() public view virtual override returns (uint256) {
        return _totalSupply;
    }

    /**
     * @dev See {IERC20-balanceOf}.
     */
    function balanceOf(address account) public view virtual override returns (uint256) {
        return _balances[account];
    }

    /**
     * @dev See {IERC20-transfer}.
     *
     * Requirements:
     *
     * - `to` cannot be the zero address.
     * - the caller must have a balance of at least `amount`.
     */
    function transfer(address to, uint256 amount) public virtual override returns (bool) {
        address owner = _msgSender();
        _transfer(owner, to, amount);
        return true;
    }

    /**
     * @dev See {IERC20-allowance}.
     */
    function allowance(address owner, address spender) public view virtual override returns (uint256) {
        return _allowances[owner][spender];
    }

    /**
     * @dev See {IERC20-approve}.
     *
     * NOTE: If `amount` is the maximum `uint256`, the allowance is not updated on
     * `transferFrom`. This is semantically equivalent to an infinite approval.
     *
     * Requirements:
     *
     * - `spender` cannot be the zero address.
     */
    function approve(address spender, uint256 amount) public virtual override returns (bool) {
        address owner = _msgSender();
        _approve(owner, spender, amount);
        return true;
    }

    /**
     * @dev See {IERC20-transferFrom}.
     *
     * Emits an {Approval} event indicating the updated allowance. This is not
     * required by the EIP. See the note at the beginning of {ERC20}.
     *
     * NOTE: Does not update the allowance if the current allowance
     * is the maximum `uint256`.
     *
     * Requirements:
     *
     * - `from` and `to` cannot be the zero address.
     * - `from` must have a balance of at least `amount`.
     * - the caller must have allowance for ``from``'s tokens of at least
     * `amount`.
     */
    function transferFrom(
        address from,
        address to,
        uint256 amount
    ) public virtual override returns (bool) {
        address spender = _msgSender();
        _spendAllowance(from, spender, amount);
        _transfer(from, to, amount);
        return true;
    }

    /**
     * @dev Atomically increases the allowance granted to `spender` by the caller.
     *
     * This is an alternative to {approve} that can be used as a mitigation for
     * problems described in {IERC20-approve}.
     *
     * Emits an {Approval} event indicating the updated allowance.
     *
     * Requirements:
     *
     * - `spender` cannot be the zero address.
     */
    function increaseAllowance(address spender, uint256 addedValue) public virtual returns (bool) {
        address owner = _msgSender();
        _approve(owner, spender, _allowances[owner][spender] + addedValue);
        return true;
    }

    /**
     * @dev Atomically decreases the allowance granted to `spender` by the caller.
     *
     * This is an alternative to {approve} that can be used as a mitigation for
     * problems described in {IERC20-approve}.
     *
     * Emits an {Approval} event indicating the updated allowance.
     *
     * Requirements:
     *
     * - `spender` cannot be the zero address.
     * - `spender` must have allowance for the caller of at least
     * `subtractedValue`.
     */
    function decreaseAllowance(address spender, uint256 subtractedValue) public virtual returns (bool) {
        address owner = _msgSender();
        uint256 currentAllowance = _allowances[owner][spender];
        require(currentAllowance >= subtractedValue, "ERC20: decreased allowance below zero");
        unchecked {
            _approve(owner, spender, currentAllowance - subtractedValue);
        }

        return true;
    }

    /**
     * @dev Moves `amount` of tokens from `sender` to `recipient`.
     *
     * This internal function is equivalent to {transfer}, and can be used to
     * e.g. implement automatic token fees, slashing mechanisms, etc.
     *
     * Emits a {Transfer} event.
     *
     * Requirements:
     *
     * - `from` cannot be the zero address.
     * - `to` cannot be the zero address.
     * - `from` must have a balance of at least `amount`.
     */
    function _transfer(
        address from,
        address to,
        uint256 amount
    ) internal virtual {
        require(from != address(0), "ERC20: transfer from the zero address");
        require(to != address(0), "ERC20: transfer to the zero address");

        _beforeTokenTransfer(from, to, amount);

        uint256 fromBalance = _balances[from];
        require(fromBalance >= amount, "ERC20: transfer amount exceeds balance");
        unchecked {
            _balances[from] = fromBalance - amount;
        }
        _balances[to] += amount;

        emit Transfer(from, to, amount);

        _afterTokenTransfer(from, to, amount);
    }

    /** @dev Creates `amount` tokens and assigns them to `account`, increasing
     * the total supply.
     *
     * Emits a {Transfer} event with `from` set to the zero address.
     *
     * Requirements:
     *
     * - `account` cannot be the zero address.
     */
    function _mint(address account, uint256 amount) internal virtual {
        require(account != address(0), "ERC20: mint to the zero address");

        _beforeTokenTransfer(address(0), account, amount);

        _totalSupply += amount;
        _balances[account] += amount;
        emit Transfer(address(0), account, amount);

        _afterTokenTransfer(address(0), account, amount);
    }

    /**
     * @dev Destroys `amount` tokens from `account`, reducing the
     * total supply.
     *
     * Emits a {Transfer} event with `to` set to the zero address.
     *
     * Requirements:
     *
     * - `account` cannot be the zero address.
     * - `account` must have at least `amount` tokens.
     */
    function _burn(address account, uint256 amount) internal virtual {
        require(account != address(0), "ERC20: burn from the zero address");

        _beforeTokenTransfer(account, address(0), amount);

        uint256 accountBalance = _balances[account];
        require(accountBalance >= amount, "ERC20: burn amount exceeds balance");
        unchecked {
            _balances[account] = accountBalance - amount;
        }
        _totalSupply -= amount;

        emit Transfer(account, address(0), amount);

        _afterTokenTransfer(account, address(0), amount);
    }

    /**
     * @dev Sets `amount` as the allowance of `spender` over the `owner` s tokens.
     *
     * This internal function is equivalent to `approve`, and can be used to
     * e.g. set automatic allowances for certain subsystems, etc.
     *
     * Emits an {Approval} event.
     *
     * Requirements:
     *
     * - `owner` cannot be the zero address.
     * - `spender` cannot be the zero address.
     */
    function _approve(
        address owner,
        address spender,
        uint256 amount
    ) internal virtual {
        require(owner != address(0), "ERC20: approve from the zero address");
        require(spender != address(0), "ERC20: approve to the zero address");

        _allowances[owner][spender] = amount;
        emit Approval(owner, spender, amount);
    }

    /**
     * @dev Spend `amount` form the allowance of `owner` toward `spender`.
     *
     * Does not update the allowance amount in case of infinite allowance.
     * Revert if not enough allowance is available.
     *
     * Might emit an {Approval} event.
     */
    function _spendAllowance(
        address owner,
        address spender,
        uint256 amount
    ) internal virtual {
        uint256 currentAllowance = allowance(owner, spender);
        if (currentAllowance != type(uint256).max) {
            require(currentAllowance >= amount, "ERC20: insufficient allowance");
            unchecked {
                _approve(owner, spender, currentAllowance - amount);
            }
        }
    }

    /**
     * @dev Hook that is called before any transfer of tokens. This includes
     * minting and burning.
     *
     * Calling conditions:
     *
     * - when `from` and `to` are both non-zero, `amount` of ``from``'s tokens
     * will be transferred to `to`.
     * - when `from` is zero, `amount` tokens will be minted for `to`.
     * - when `to` is zero, `amount` of ``from``'s tokens will be burned.
     * - `from` and `to` are never both zero.
     *
     * To learn more about hooks, head to xref:ROOT:extending-contracts.adoc#using-hooks[Using Hooks].
     */
    function _beforeTokenTransfer(
        address from,
        address to,
        uint256 amount
    ) internal virtual {}

    /**
     * @dev Hook that is called after any transfer of tokens. This includes
     * minting and burning.
     *
     * Calling conditions:
     *
     * - when `from` and `to` are both non-zero, `amount` of ``from``'s tokens
     * has been transferred to `to`.
     * - when `from` is zero, `amount` tokens have been minted for `to`.
     * - when `to` is zero, `amount` of ``from``'s tokens have been burned.
     * - `from` and `to` are never both zero.
     *
     * To learn more about hooks, head to xref:ROOT:extending-contracts.adoc#using-hooks[Using Hooks].
     */
    function _afterTokenTransfer(
        address from,
        address to,
        uint256 amount
    ) internal virtual {}
}
/*
  ReachToken essentially emulates Algorand Standard Assets on Ethereum, but doesn't include things like clawback or a separation of management and creator.
 */
contract ReachToken is ERC20 {
  address private _creator;
  string private _url;
  string private _metadata;
  uint8 private _decimals;

  constructor (
    string memory name_,
    string memory symbol_,
    string memory url_,
    string memory metadata_,
    uint256 supply_,
    uint256 decimals_
  ) ERC20(name_, symbol_) {
    _creator = _msgSender();
    _mint(_creator, supply_);
    _url = url_;
    _metadata = metadata_;
    _decimals = uint8(decimals_);
  }

  function url() public view returns (string memory) { return _url; }

  function metadata() public view returns (string memory) { return _metadata; }

  function decimals() public view override returns (uint8) { return _decimals; }

  function burn(uint256 amount) public virtual returns (bool) {
    require(_msgSender() == _creator, "must be creator");
    _burn(_creator, amount);
    return true;
  }

  function destroy() public virtual {
    require(_msgSender() == _creator, "must be creator");
    require(totalSupply() == 0, "must be no supply");
    selfdestruct(payable(_creator));
  }
}

// Generated code includes meaning of numbers
error ReachError(uint256 msg);

contract Stdlib {
  function safeAdd(uint256 x, uint256 y) internal pure returns (uint256 z) {
    require((z = x + y) >= x, "add overflow"); }
  function safeSub(uint256 x, uint256 y) internal pure returns (uint256 z) {
    require((z = x - y) <= x, "sub wraparound"); }
  function safeMul(uint256 x, uint256 y) internal pure returns (uint256 z) {
    require(y == 0 || (z = x * y) / y == x, "mul overflow"); }
  function safeDiv(uint256 x, uint256 y) internal pure returns (uint256 z) {
    require(y != 0, "div by zero"); z = x / y; }
  function safeMod(uint256 x, uint256 y) internal pure returns (uint256 z) {
    require(y != 0, "div by zero"); z = x % y; }

  function unsafeAdd(uint256 x, uint256 y) internal pure returns (uint256 z) {
    unchecked { z = x + y; } }
  function unsafeSub(uint256 x, uint256 y) internal pure returns (uint256 z) {
    unchecked { z = x - y; } }
  function unsafeMul(uint256 x, uint256 y) internal pure returns (uint256 z) {
    unchecked { z = x * y; } }
  function unsafeDiv(uint256 x, uint256 y) internal pure returns (uint256 z) {
    unchecked { z = x / y; } }
  function unsafeMod(uint256 x, uint256 y) internal pure returns (uint256 z) {
    unchecked { z = x % y; } }

  // Bytes.fromUInt: x as n big-endian bytes, left-aligned in a bytes32.
  function safeUIntToBytes(uint256 x, uint256 n) internal pure returns (bytes32) {
    require(n == 32 || x >> (8 * n) == 0, "Bytes.fromUInt overflow");
    return bytes32(x << (256 - 8 * n)); }

  // BytesDyn.slice: n bytes of b from start, left-aligned in a bytes32.
  // Unless check is set, the caller has proved that the range is in bounds.
  function bytesDynSlice(bytes memory b, uint256 start, uint256 n, bool check) internal pure returns (bytes32 r) {
    if (check) {
      require(start <= b.length && n <= b.length - start, "BytesDyn.slice out of bounds"); }
    assembly { r := mload(add(add(b, 32), start)) } }

  function safeSqrt(uint256 y) internal pure returns (uint256 z) {
    if (y > 3) {
      z = y;
      uint256 x = y / 2 + 1;
      while (x < z) {
        z = x;
        x = (y / x + x) / 2;
      }
    } else if (y != 0) {
      z = 1;
    }
  }

  // From OpenZeppelin --- MIT license
  function uintToStringDyn(uint256 value) internal pure returns (string memory) {
        // Inspired by OraclizeAPI's implementation - MIT licence
        // https://github.com/oraclize/ethereum-api/blob/b42146b063c7d6ee1358846c198246239e9360e8/oraclizeAPI_0.4.25.sol

        if (value == 0) {
            return "0";
        }
        uint256 temp = value;
        uint256 digits;
        while (temp != 0) {
            digits++;
            temp /= 10;
        }
        bytes memory buffer = new bytes(digits);
        while (value != 0) {
            digits -= 1;
            buffer[digits] = bytes1(uint8(48 + uint256(value % 10)));
            value /= 10;
        }
        return string(buffer);
    }

  function reachRequire(bool succ, uint256 errMsg) internal pure {
    if ( ! succ ) {
      revert ReachError(errMsg);
    }
  }

  function checkFunReturn(bool succ, bytes memory returnData, uint256 errMsg) internal pure returns (bytes memory) {
    if (succ) {
      return returnData;
    } else {
      if (returnData.length > 0) {
        assembly {
          let returnData_size := mload(returnData)
          revert(add(32, returnData), returnData_size)
        }
      } else {
        revert ReachError(errMsg);
      }
    }
  }

  function tokenAllowance(address payable token, address owner, address spender) internal returns (uint256 amt) {
    (bool ok, bytes memory ret) = token.call{value: uint256(0)}(abi.encodeWithSelector(IERC20.allowance.selector, owner, spender));
    checkFunReturn(ok, ret, 0 /*'token.allowance'*/);
    amt = abi.decode(ret, (uint256));
  }

  // Pays ETH. It forwards all the gas, so that any wallet can be paid, and does
  // not copy what the recipient returns, which would cost the caller gas. The
  // recipient can call anything: use it only while `locked` is held.
  function safeTransfer(address payable to, uint256 amt, uint256 errMsg) internal {
    bool ok;
    assembly ("memory-safe") {
      ok := call(gas(), to, amt, 0, 0, 0, 0)
    }
    reachRequire(ok, errMsg);
  }

  // Whether a call that did not revert worked. Some tokens return nothing, but
  // so does a call to an address without code.
  function tokenSucceeded(address token, bytes memory ret) internal view returns (bool) {
    return ret.length == 0 ? token.code.length > 0 : abi.decode(ret, (bool));
  }

  function tokenTransferFrom(address payable token, address sender, address recipient, uint256 amt) internal returns (bool res) {
    (bool ok, bytes memory ret) = token.call{value: uint256(0)}(abi.encodeWithSelector(IERC20.transferFrom.selector, sender, recipient, amt));
    checkFunReturn(ok, ret, 1 /*'token.transferFrom'*/);
    res = tokenSucceeded(token, ret);
  }

  function tokenTransfer(address payable token, address recipient, uint256 amt) internal returns (bool res) {
    (bool ok, bytes memory ret) = token.call{value: uint256(0)}(abi.encodeWithSelector(IERC20.transfer.selector, recipient, amt));
    checkFunReturn(ok, ret, 2 /*'token.transfer'*/);
    res = tokenSucceeded(token, ret);
  }
  function safeTokenTransfer(address payable token, address recipient, uint256 amt) internal {
    require(tokenTransfer(token, recipient, amt));
  }

  function reachTokenBurn(address payable token, uint256 amt) internal returns (bool res) {
    (bool ok, bytes memory ret) = token.call{value: uint256(0)}(abi.encodeWithSelector(ReachToken.burn.selector, amt));
    checkFunReturn(ok, ret, 3 /*'token.burn'*/);
    res = abi.decode(ret, (bool));
  }
  function safeReachTokenBurn(address payable token, uint256 amt) internal {
    require(reachTokenBurn(token, amt));
  }

  function reachTokenDestroy(address payable token) internal returns (bool res) {
    (bool ok, bytes memory ret) = token.call{value: uint256(0)}(abi.encodeWithSelector(ReachToken.destroy.selector));
    checkFunReturn(ok, ret, 4 /*'token.destroy'*/);
    res = true;
  }
  function safeReachTokenDestroy(address payable token) internal {
    require(reachTokenDestroy(token));
  }

  function readPayAmt(address sender, address payable token) internal returns (uint256 amt) {
    amt = tokenAllowance(token, sender, address(this));
    require(checkPayAmt(sender, token, amt));
  }

  function checkPayAmt(address sender, address payable token, uint256 amt) internal returns (bool) {
    return tokenTransferFrom(token, sender, address(this), amt);
  }

  function tokenApprove(address payable token, address spender, uint256 amt) internal returns (bool res) {
    (bool ok, bytes memory ret) = token.call{value: uint256(0)}(abi.encodeWithSelector(IERC20.approve.selector, spender, amt));
    checkFunReturn(ok, ret, 5 /*'token.approve'*/);
    res = tokenSucceeded(token, ret);
  }

  function tokenBalanceOf(address payable token, address owner) internal returns (uint256 res) {
    (bool ok, bytes memory ret) = token.call{value: uint256(0) }(abi.encodeWithSelector(IERC20.balanceOf.selector, owner));
    checkFunReturn(ok, ret, 6 /*'token.balanceOf'*/);
    res = abi.decode(ret, (uint256));
  }
}

enum _enum_T0 {None, Some}
struct T0 {
  _enum_T0 which;
  bool _None;
  bool _Some;
  }
struct T1 {
  address payable _merchant;
  uint256 _pending;
  uint256 _price;
  uint256 _revision;
  uint256 _stage;
  }
enum _enum_T2 {None, Some}
struct T2 {
  _enum_T2 which;
  bool _None;
  T1 _Some;
  }
enum _enum_T3 {None, Some}
struct T3 {
  _enum_T3 which;
  bool _None;
  uint256 _Some;
  }
struct T4 {
  uint256 _period;
  uint256 _reserved;
  uint256 _settled;
  uint256 _status;
  }
enum _enum_T5 {None, Some}
struct T5 {
  _enum_T5 which;
  bool _None;
  T4 _Some;
  }
struct T6 {
  uint256 elem0;
  uint256 elem1;
  uint256 elem2;
  uint256 elem3;
  }
struct T7 {
  address payable elem0;
  uint256 elem1;
  uint256 elem2;
  uint256 elem3;
  uint256 elem4;
  }
struct T8 {
  bytes32 elem0;
  uint256 elem1;
  uint256 elem2;
  uint256 elem3;
  }
struct T9 {
  bytes32 elem0;
  uint256 elem1;
  uint256 elem2;
  }
struct T11 {
  bytes32 elem0;
  address payable elem1;
  bytes32 elem2;
  uint256 elem3;
  }
struct T12 {
  bytes32 elem0;
  uint256 elem1;
  }
struct T13 {
  bytes32 elem0;
  uint256 elem1;
  bool elem2;
  }
struct T14 {
  address payable elem0;
  }
enum _enum_T15 {Desk_amend0_272, Desk_applied0_272, Desk_failed0_272, Desk_freeze0_272, Desk_open0_272, Desk_refund0_272, Desk_revoke0_272, Desk_settle0_272, Owner_approveMerchant0_272, Owner_removeMerchant0_272, Owner_unfreeze0_272}
struct T15 {
  _enum_T15 which;
  T8 _Desk_amend0_272;
  T9 _Desk_applied0_272;
  T9 _Desk_failed0_272;
  bool _Desk_freeze0_272;
  T11 _Desk_open0_272;
  T12 _Desk_refund0_272;
  bool _Desk_revoke0_272;
  T13 _Desk_settle0_272;
  T14 _Owner_approveMerchant0_272;
  T14 _Owner_removeMerchant0_272;
  bool _Owner_unfreeze0_272;
  }
struct T16 {
  uint256 elem0;
  T15 elem1;
  }
struct T17 {
  address payable v2572;
  address payable v2573;
  bytes32 v2574;
  uint256 v2575;
  uint256 v2576;
  uint256 v2577;
  uint256 v2578;
  uint256 v2579;
  uint256 v2581;
  uint256 v2625;
  uint256 v2626;
  uint256 v2627;
  uint256 v2628;
  }
struct T18 {
  uint256 elem0;
  address payable elem1;
  address payable elem2;
  bytes32 elem3;
  uint256 elem4;
  uint256 elem5;
  uint256 elem6;
  uint256 elem7;
  uint256 elem8;
  }
struct T19 {
  address payable elem0;
  address payable elem1;
  bytes32 elem2;
  uint256 elem3;
  uint256 elem4;
  uint256 elem5;
  uint256 elem6;
  uint256 elem7;
  uint256 elem8;
  uint256 elem9;
  uint256 elem10;
  uint256 elem11;
  uint256 elem12;
  uint256 elem13;
  }
contract ReachContract is Stdlib {
  uint256 current_step;
  uint256 current_time;
    bytes current_svbs;
  uint256 creation_time;
     uint8 locked; /* 0, 1: open, 2: held by a step, 3: during a remote call, 4: during one that may send ETH back, 5: ended */
  function _reachCreationTime() external view returns (uint256) { return creation_time; }
  function _reachCurrentTime() external view returns (uint256) {
    return current_time;
    }
  function _reachCurrentState() external view returns (uint256, bytes memory) {
    return (current_step, current_svbs);
    }
  event Log_book(uint256 v0, uint256 v1, uint256 v2, uint256 v3);
  event _reach_e0(address _who, T18 _a);
  event _reach_e2(address _who, T16 _a);
  event _reach_oe_v2975(uint256 v0);
  event _reach_oe_v3628(bool v0);
  event _reach_oe_v4237(bool v0);
  event _reach_oe_v4796(bool v0);
  event _reach_oe_v5410(bool v0);
  event _reach_oe_v6001(bool v0);
  event _reach_oe_v6562(bool v0);
  event _reach_oe_v7179(bool v0);
  event _reach_oe_v7739(bool v0);
  event _reach_oe_v8294(bool v0);
  event _reach_oe_v8851(bool v0);
  receive () external payable {
    reachRequire((msg.value == 0), uint256(88) /*'this contract does not take ETH now'*/);
    }
  function _reachEnter(uint256 errMsg) internal view {
    reachRequire(locked < 2, errMsg);
    }
  function _reachLeave() internal pure {
    }
  function _reachEnd() internal pure {
    }
  mapping (address => T0) _reachm_0;
  function __reachm_0Ref(address addr) internal view returns (T0 memory res) {
    if (_reachm_0[addr].which == _enum_T0.Some) {
      res = _reachm_0[addr];
      }
    else {
      res.which = _enum_T0.None;
      res._None = false;
      }
    }
  mapping (bytes32 => T2) _reachm_1;
  function __reachm_1Ref(bytes32 addr) internal view returns (T2 memory res) {
    if (_reachm_1[addr].which == _enum_T2.Some) {
      res = _reachm_1[addr];
      }
    else {
      res.which = _enum_T2.None;
      res._None = false;
      }
    }
  mapping (bytes32 => T3) _reachm_2;
  function __reachm_2Ref(bytes32 addr) internal view returns (T3 memory res) {
    if (_reachm_2[addr].which == _enum_T3.Some) {
      res = _reachm_2[addr];
      }
    else {
      res.which = _enum_T3.None;
      res._None = false;
      }
    }
  mapping (uint256 => T5) _reachm_3;
  function __reachm_3Ref(uint256 addr) internal view returns (T5 memory res) {
    if (_reachm_3[addr].which == _enum_T5.Some) {
      res = _reachm_3[addr];
      }
    else {
      res.which = _enum_T5.None;
      res._None = false;
      }
    }
  struct Memory {
    bool nil;
    uint256 _reachr_Desk_amend;
    bool _reachr_Desk_applied;
    bool _reachr_Desk_failed;
    bool _reachr_Desk_freeze;
    bool _reachr_Desk_open;
    bool _reachr_Desk_refund;
    bool _reachr_Desk_revoke;
    bool _reachr_Desk_settle;
    T6 _reachr_Mandate_book;
    uint256 _reachr_Mandate_budget;
    address payable _reachr_Mandate_desk;
    uint256 _reachr_Mandate_expiry;
    uint256 _reachr_Mandate_maxOrder;
    uint256 _reachr_Mandate_maxPayment;
    bool _reachr_Mandate_merchant;
    T7 _reachr_Mandate_order;
    address payable _reachr_Mandate_owner;
    bool _reachr_Owner_approveMerchant;
    bool _reachr_Owner_removeMerchant;
    bool _reachr_Owner_unfreeze;
    }
  struct _F51319 {
    T8 v51232;
    T15 v51233;
    }
  function _reacha_Desk_amend(T8 memory _a, Memory memory _Memory) internal  {
    _F51319[] memory _reachFrame;
    assembly ("memory-safe") {
      let _reachFp := mload(0x40)
      calldatacopy(_reachFp, calldatasize(), 64)
      let _reachFa := add(_reachFp, 64)
      mstore(_reachFa, 1)
      mstore(add(_reachFa, 32), _reachFp)
      mstore(0x40, add(_reachFa, 64))
      _reachFrame := _reachFa
      }
    _F51319 memory _f = _reachFrame[0];
    { T8 memory _fresh; _f.v51232 = _fresh; }
    _f.v51232.elem0 = _a.elem0;
    _f.v51232.elem1 = _a.elem1;
    _f.v51232.elem2 = _a.elem2;
    _f.v51232.elem3 = _a.elem3;
    { T15 memory _fresh; _f.v51233 = _fresh; }
    _f.v51233.which = _enum_T15.Desk_amend0_272;
    _f.v51233._Desk_amend0_272 = _f.v51232;
    T16  memory _ja;
    _ja.elem0 = (uint256(0));
    _ja.elem1 = _f.v51233;
    _reachi_2(_ja, _Memory);
    }
  struct _F51320 {
    T9 v51243;
    T15 v51244;
    }
  function _reacha_Desk_applied(T9 memory _a, Memory memory _Memory) internal  {
    _F51320[] memory _reachFrame;
    assembly ("memory-safe") {
      let _reachFp := mload(0x40)
      calldatacopy(_reachFp, calldatasize(), 64)
      let _reachFa := add(_reachFp, 64)
      mstore(_reachFa, 1)
      mstore(add(_reachFa, 32), _reachFp)
      mstore(0x40, add(_reachFa, 64))
      _reachFrame := _reachFa
      }
    _F51320 memory _f = _reachFrame[0];
    { T9 memory _fresh; _f.v51243 = _fresh; }
    _f.v51243.elem0 = _a.elem0;
    _f.v51243.elem1 = _a.elem1;
    _f.v51243.elem2 = _a.elem2;
    { T15 memory _fresh; _f.v51244 = _fresh; }
    _f.v51244.which = _enum_T15.Desk_applied0_272;
    _f.v51244._Desk_applied0_272 = _f.v51243;
    T16  memory _ja;
    _ja.elem0 = (uint256(0));
    _ja.elem1 = _f.v51244;
    _reachi_2(_ja, _Memory);
    }
  struct _F51321 {
    T9 v51253;
    T15 v51254;
    }
  function _reacha_Desk_failed(T9 memory _a, Memory memory _Memory) internal  {
    _F51321[] memory _reachFrame;
    assembly ("memory-safe") {
      let _reachFp := mload(0x40)
      calldatacopy(_reachFp, calldatasize(), 64)
      let _reachFa := add(_reachFp, 64)
      mstore(_reachFa, 1)
      mstore(add(_reachFa, 32), _reachFp)
      mstore(0x40, add(_reachFa, 64))
      _reachFrame := _reachFa
      }
    _F51321 memory _f = _reachFrame[0];
    { T9 memory _fresh; _f.v51253 = _fresh; }
    _f.v51253.elem0 = _a.elem0;
    _f.v51253.elem1 = _a.elem1;
    _f.v51253.elem2 = _a.elem2;
    { T15 memory _fresh; _f.v51254 = _fresh; }
    _f.v51254.which = _enum_T15.Desk_failed0_272;
    _f.v51254._Desk_failed0_272 = _f.v51253;
    T16  memory _ja;
    _ja.elem0 = (uint256(0));
    _ja.elem1 = _f.v51254;
    _reachi_2(_ja, _Memory);
    }
  struct _F51322 {
    bool v51260;
    T15 v51261;
    }
  function _reacha_Desk_freeze(bool _a, Memory memory _Memory) internal  {
    _F51322[] memory _reachFrame;
    assembly ("memory-safe") {
      let _reachFp := mload(0x40)
      calldatacopy(_reachFp, calldatasize(), 64)
      let _reachFa := add(_reachFp, 64)
      mstore(_reachFa, 1)
      mstore(add(_reachFa, 32), _reachFp)
      mstore(0x40, add(_reachFa, 64))
      _reachFrame := _reachFa
      }
    _F51322 memory _f = _reachFrame[0];
    { T15 memory _fresh; _f.v51261 = _fresh; }
    _f.v51261.which = _enum_T15.Desk_freeze0_272;
    _f.v51261._Desk_freeze0_272 = _f.v51260;
    T16  memory _ja;
    _ja.elem0 = (uint256(0));
    _ja.elem1 = _f.v51261;
    _reachi_2(_ja, _Memory);
    }
  struct _F51323 {
    T11 v51268;
    T15 v51269;
    }
  function _reacha_Desk_open(T11 memory _a, Memory memory _Memory) internal  {
    _F51323[] memory _reachFrame;
    assembly ("memory-safe") {
      let _reachFp := mload(0x40)
      calldatacopy(_reachFp, calldatasize(), 64)
      let _reachFa := add(_reachFp, 64)
      mstore(_reachFa, 1)
      mstore(add(_reachFa, 32), _reachFp)
      mstore(0x40, add(_reachFa, 64))
      _reachFrame := _reachFa
      }
    _F51323 memory _f = _reachFrame[0];
    { T11 memory _fresh; _f.v51268 = _fresh; }
    _f.v51268.elem0 = _a.elem0;
    _f.v51268.elem1 = _a.elem1;
    _f.v51268.elem2 = _a.elem2;
    _f.v51268.elem3 = _a.elem3;
    { T15 memory _fresh; _f.v51269 = _fresh; }
    _f.v51269.which = _enum_T15.Desk_open0_272;
    _f.v51269._Desk_open0_272 = _f.v51268;
    T16  memory _ja;
    _ja.elem0 = (uint256(0));
    _ja.elem1 = _f.v51269;
    _reachi_2(_ja, _Memory);
    }
  struct _F51324 {
    T12 v51278;
    T15 v51279;
    }
  function _reacha_Desk_refund(T12 memory _a, Memory memory _Memory) internal  {
    _F51324[] memory _reachFrame;
    assembly ("memory-safe") {
      let _reachFp := mload(0x40)
      calldatacopy(_reachFp, calldatasize(), 64)
      let _reachFa := add(_reachFp, 64)
      mstore(_reachFa, 1)
      mstore(add(_reachFa, 32), _reachFp)
      mstore(0x40, add(_reachFa, 64))
      _reachFrame := _reachFa
      }
    _F51324 memory _f = _reachFrame[0];
    { T12 memory _fresh; _f.v51278 = _fresh; }
    _f.v51278.elem0 = _a.elem0;
    _f.v51278.elem1 = _a.elem1;
    { T15 memory _fresh; _f.v51279 = _fresh; }
    _f.v51279.which = _enum_T15.Desk_refund0_272;
    _f.v51279._Desk_refund0_272 = _f.v51278;
    T16  memory _ja;
    _ja.elem0 = (uint256(0));
    _ja.elem1 = _f.v51279;
    _reachi_2(_ja, _Memory);
    }
  struct _F51325 {
    bool v51284;
    T15 v51285;
    }
  function _reacha_Desk_revoke(bool _a, Memory memory _Memory) internal  {
    _F51325[] memory _reachFrame;
    assembly ("memory-safe") {
      let _reachFp := mload(0x40)
      calldatacopy(_reachFp, calldatasize(), 64)
      let _reachFa := add(_reachFp, 64)
      mstore(_reachFa, 1)
      mstore(add(_reachFa, 32), _reachFp)
      mstore(0x40, add(_reachFa, 64))
      _reachFrame := _reachFa
      }
    _F51325 memory _f = _reachFrame[0];
    { T15 memory _fresh; _f.v51285 = _fresh; }
    _f.v51285.which = _enum_T15.Desk_revoke0_272;
    _f.v51285._Desk_revoke0_272 = _f.v51284;
    T16  memory _ja;
    _ja.elem0 = (uint256(0));
    _ja.elem1 = _f.v51285;
    _reachi_2(_ja, _Memory);
    }
  struct _F51326 {
    T13 v51291;
    T15 v51292;
    }
  function _reacha_Desk_settle(T13 memory _a, Memory memory _Memory) internal  {
    _F51326[] memory _reachFrame;
    assembly ("memory-safe") {
      let _reachFp := mload(0x40)
      calldatacopy(_reachFp, calldatasize(), 64)
      let _reachFa := add(_reachFp, 64)
      mstore(_reachFa, 1)
      mstore(add(_reachFa, 32), _reachFp)
      mstore(0x40, add(_reachFa, 64))
      _reachFrame := _reachFa
      }
    _F51326 memory _f = _reachFrame[0];
    { T13 memory _fresh; _f.v51291 = _fresh; }
    _f.v51291.elem0 = _a.elem0;
    _f.v51291.elem1 = _a.elem1;
    _f.v51291.elem2 = _a.elem2;
    { T15 memory _fresh; _f.v51292 = _fresh; }
    _f.v51292.which = _enum_T15.Desk_settle0_272;
    _f.v51292._Desk_settle0_272 = _f.v51291;
    T16  memory _ja;
    _ja.elem0 = (uint256(0));
    _ja.elem1 = _f.v51292;
    _reachi_2(_ja, _Memory);
    }
  struct _F51327 {
    T5 v2616;
    T4 v2617;
    T4 v2618;
    T6 v2623;
    }
  function _reacha_Mandate_book(bool _a, Memory memory _Memory) internal view {
    _F51327[] memory _reachFrame;
    assembly ("memory-safe") {
      let _reachFp := mload(0x40)
      calldatacopy(_reachFp, calldatasize(), 128)
      let _reachFa := add(_reachFp, 128)
      mstore(_reachFa, 1)
      mstore(add(_reachFa, 32), _reachFp)
      mstore(0x40, add(_reachFa, 64))
      _reachFrame := _reachFa
      }
    _F51327 memory _f = _reachFrame[0];
    reachRequire(((current_step == uint256(3))), uint256(7) /*'(./CommercePolicy.verum:51:6:property binding,[],Just "Incorrect state: not leaf")'*/);
    (T17 memory _svs) = abi.decode(current_svbs, (T17));
    _f.v2616 = __reachm_3Ref(uint256(0));
    { T4 memory _fresh; _f.v2617 = _fresh; }
    _f.v2617._period = uint256(0);
    _f.v2617._reserved = uint256(0);
    _f.v2617._settled = uint256(0);
    _f.v2617._status = uint256(0);
    _f.v2618 = (_f.v2616.which == _enum_T5.Some ? _f.v2616._Some : _f.v2617);
    { T6 memory _fresh; _f.v2623 = _fresh; }
    _f.v2623.elem0 = (_f.v2618._reserved);
    _f.v2623.elem1 = (_f.v2618._settled);
    _f.v2623.elem2 = (_f.v2618._period);
    _f.v2623.elem3 = (_f.v2618._status);
    _Memory._reachr_Mandate_book = _f.v2623;
    }
  function _reacha_Mandate_budget(bool _a, Memory memory _Memory) internal view {
    reachRequire(((current_step == uint256(3))), uint256(8) /*'(./CommercePolicy.verum:45:8:property binding,[],Just "Incorrect state: not leaf")'*/);
    (T17 memory _svs) = abi.decode(current_svbs, (T17));
    _Memory._reachr_Mandate_budget = _svs.v2575;
    }
  function _reacha_Mandate_desk(bool _a, Memory memory _Memory) internal view {
    reachRequire(((current_step == uint256(3))), uint256(9) /*'(./CommercePolicy.verum:43:6:property binding,[],Just "Incorrect state: not leaf")'*/);
    (T17 memory _svs) = abi.decode(current_svbs, (T17));
    _Memory._reachr_Mandate_desk = _svs.v2573;
    }
  function _reacha_Mandate_expiry(bool _a, Memory memory _Memory) internal view {
    reachRequire(((current_step == uint256(3))), uint256(10) /*'(./CommercePolicy.verum:48:8:property binding,[],Just "Incorrect state: not leaf")'*/);
    (T17 memory _svs) = abi.decode(current_svbs, (T17));
    _Memory._reachr_Mandate_expiry = _svs.v2579;
    }
  function _reacha_Mandate_maxOrder(bool _a, Memory memory _Memory) internal view {
    reachRequire(((current_step == uint256(3))), uint256(11) /*'(./CommercePolicy.verum:47:10:property binding,[],Just "Incorrect state: not leaf")'*/);
    (T17 memory _svs) = abi.decode(current_svbs, (T17));
    _Memory._reachr_Mandate_maxOrder = _svs.v2577;
    }
  function _reacha_Mandate_maxPayment(bool _a, Memory memory _Memory) internal view {
    reachRequire(((current_step == uint256(3))), uint256(12) /*'(./CommercePolicy.verum:46:12:property binding,[],Just "Incorrect state: not leaf")'*/);
    (T17 memory _svs) = abi.decode(current_svbs, (T17));
    _Memory._reachr_Mandate_maxPayment = _svs.v2576;
    }
  struct _F51333 {
    T0 v2598;
    }
  function _reacha_Mandate_merchant(address payable _a, Memory memory _Memory) internal view {
    _F51333[] memory _reachFrame;
    assembly ("memory-safe") {
      let _reachFp := mload(0x40)
      calldatacopy(_reachFp, calldatasize(), 32)
      let _reachFa := add(_reachFp, 32)
      mstore(_reachFa, 1)
      mstore(add(_reachFa, 32), _reachFp)
      mstore(0x40, add(_reachFa, 64))
      _reachFrame := _reachFa
      }
    _F51333 memory _f = _reachFrame[0];
    reachRequire(((current_step == uint256(3))), uint256(13) /*'(./CommercePolicy.verum:49:10:property binding,[],Just "Incorrect state: not leaf")'*/);
    (T17 memory _svs) = abi.decode(current_svbs, (T17));
    _f.v2598 = __reachm_0Ref((_a));
    _Memory._reachr_Mandate_merchant = ((_f.v2598.which == _enum_T0.Some ? _f.v2598._Some : false));
    }
  struct _F51334 {
    T2 v2601;
    T1 v2602;
    T1 v2603;
    T7 v2614;
    }
  function _reacha_Mandate_order(bytes32 _a, Memory memory _Memory) internal view {
    _F51334[] memory _reachFrame;
    assembly ("memory-safe") {
      let _reachFp := mload(0x40)
      calldatacopy(_reachFp, calldatasize(), 128)
      let _reachFa := add(_reachFp, 128)
      mstore(_reachFa, 1)
      mstore(add(_reachFa, 32), _reachFp)
      mstore(0x40, add(_reachFa, 64))
      _reachFrame := _reachFa
      }
    _F51334 memory _f = _reachFrame[0];
    reachRequire(((current_step == uint256(3))), uint256(14) /*'(./CommercePolicy.verum:50:7:property binding,[],Just "Incorrect state: not leaf")'*/);
    (T17 memory _svs) = abi.decode(current_svbs, (T17));
    _f.v2601 = __reachm_1Ref((_a));
    { T1 memory _fresh; _f.v2602 = _fresh; }
    _f.v2602._merchant = _svs.v2573;
    _f.v2602._pending = uint256(0);
    _f.v2602._price = uint256(0);
    _f.v2602._revision = uint256(0);
    _f.v2602._stage = uint256(0);
    _f.v2603 = (_f.v2601.which == _enum_T2.Some ? _f.v2601._Some : _f.v2602);
    { T7 memory _fresh; _f.v2614 = _fresh; }
    _f.v2614.elem0 = (_f.v2603._merchant);
    _f.v2614.elem1 = (_f.v2603._price);
    _f.v2614.elem2 = (_f.v2603._revision);
    _f.v2614.elem3 = (_f.v2603._pending);
    _f.v2614.elem4 = (_f.v2603._stage);
    _Memory._reachr_Mandate_order = _f.v2614;
    }
  function _reacha_Mandate_owner(bool _a, Memory memory _Memory) internal view {
    reachRequire(((current_step == uint256(3))), uint256(15) /*'(./CommercePolicy.verum:44:7:property binding,[],Just "Incorrect state: not leaf")'*/);
    (T17 memory _svs) = abi.decode(current_svbs, (T17));
    _Memory._reachr_Mandate_owner = _svs.v2572;
    }
  struct _F51336 {
    T14 v51299;
    T15 v51300;
    }
  function _reacha_Owner_approveMerchant(address payable _a, Memory memory _Memory) internal  {
    _F51336[] memory _reachFrame;
    assembly ("memory-safe") {
      let _reachFp := mload(0x40)
      calldatacopy(_reachFp, calldatasize(), 64)
      let _reachFa := add(_reachFp, 64)
      mstore(_reachFa, 1)
      mstore(add(_reachFa, 32), _reachFp)
      mstore(0x40, add(_reachFa, 64))
      _reachFrame := _reachFa
      }
    _F51336 memory _f = _reachFrame[0];
    { T14 memory _fresh; _f.v51299 = _fresh; }
    _f.v51299.elem0 = _a;
    { T15 memory _fresh; _f.v51300 = _fresh; }
    _f.v51300.which = _enum_T15.Owner_approveMerchant0_272;
    _f.v51300._Owner_approveMerchant0_272 = _f.v51299;
    T16  memory _ja;
    _ja.elem0 = (uint256(0));
    _ja.elem1 = _f.v51300;
    _reachi_2(_ja, _Memory);
    }
  struct _F51337 {
    T14 v51305;
    T15 v51306;
    }
  function _reacha_Owner_removeMerchant(address payable _a, Memory memory _Memory) internal  {
    _F51337[] memory _reachFrame;
    assembly ("memory-safe") {
      let _reachFp := mload(0x40)
      calldatacopy(_reachFp, calldatasize(), 64)
      let _reachFa := add(_reachFp, 64)
      mstore(_reachFa, 1)
      mstore(add(_reachFa, 32), _reachFp)
      mstore(0x40, add(_reachFa, 64))
      _reachFrame := _reachFa
      }
    _F51337 memory _f = _reachFrame[0];
    { T14 memory _fresh; _f.v51305 = _fresh; }
    _f.v51305.elem0 = _a;
    { T15 memory _fresh; _f.v51306 = _fresh; }
    _f.v51306.which = _enum_T15.Owner_removeMerchant0_272;
    _f.v51306._Owner_removeMerchant0_272 = _f.v51305;
    T16  memory _ja;
    _ja.elem0 = (uint256(0));
    _ja.elem1 = _f.v51306;
    _reachi_2(_ja, _Memory);
    }
  struct _F51338 {
    bool v51310;
    T15 v51311;
    }
  function _reacha_Owner_unfreeze(bool _a, Memory memory _Memory) internal  {
    _F51338[] memory _reachFrame;
    assembly ("memory-safe") {
      let _reachFp := mload(0x40)
      calldatacopy(_reachFp, calldatasize(), 64)
      let _reachFa := add(_reachFp, 64)
      mstore(_reachFa, 1)
      mstore(add(_reachFa, 32), _reachFp)
      mstore(0x40, add(_reachFa, 64))
      _reachFrame := _reachFa
      }
    _F51338 memory _f = _reachFrame[0];
    { T15 memory _fresh; _f.v51311 = _fresh; }
    _f.v51311.which = _enum_T15.Owner_unfreeze0_272;
    _f.v51311._Owner_unfreeze0_272 = _f.v51310;
    T16  memory _ja;
    _ja.elem0 = (uint256(0));
    _ja.elem1 = _f.v51311;
    _reachi_2(_ja, _Memory);
    }
  function _reachi_0(T18 memory _a, Memory memory _Memory) internal  {
    _reachEnter(uint256(16) /*'locked'*/);
    emit _reach_e0(msg.sender, _a);
    reachRequire((((_a.elem0) == uint256(0)) || (current_time == (_a.elem0))), uint256(17) /*'time check at ./CommercePolicy.verum:60:10:dot'*/);
    reachRequire(((((_a.elem5) > uint256(0)) ? ((_a.elem5) <= (_a.elem6)) : false)), uint256(18) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:62:6:application call to "check" (defined at: reach standard library:49:32:function exp)],Just "a payment fits in an order")'*/);
    reachRequire(((((_a.elem6) <= (_a.elem4)) ? ((_a.elem4) < uint256(115792089237316195423570985008687907853269984665640564039457584007913129639935)) : false)), uint256(19) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:63:6:application call to "check" (defined at: reach standard library:49:32:function exp)],Just "an order fits in the budget")'*/);
    reachRequire((((_a.elem7) > uint256(0))), uint256(20) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:64:6:application call to "check" (defined at: reach standard library:49:32:function exp)],Just "a period has a length")'*/);
    reachRequire(((((_a.elem1) == (_a.elem2)) ? false : true)), uint256(21) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:65:6:application call to "check" (defined at: reach standard library:49:32:function exp)],Just "the desk is not the owner")'*/);
    reachRequire((msg.value == uint256(0)), uint256(22) /*'(./CommercePolicy.verum:60:10:dot,[],"verify network token pay amount")'*/);
    reachRequire(((uint256(block.timestamp) < (_a.elem8))), uint256(23) /*'(./CommercePolicy.verum:68:8:application,[],Just "not expired yet")'*/);
    T19  memory _ja;
    _ja.elem0 = (_a.elem1);
    _ja.elem1 = (_a.elem2);
    _ja.elem2 = (_a.elem3);
    _ja.elem3 = (_a.elem4);
    _ja.elem4 = (_a.elem5);
    _ja.elem5 = (_a.elem6);
    _ja.elem6 = (_a.elem7);
    _ja.elem7 = (_a.elem8);
    _ja.elem8 = uint256(block.timestamp);
    _ja.elem9 = uint256(0);
    _ja.elem10 = uint256(0);
    _ja.elem11 = uint256(0);
    _ja.elem12 = uint256(0);
    _ja.elem13 = uint256(block.number);
    _reachl_1(_ja, _Memory);
    }
  struct _F51340 {
    T8 v2906;
    T2 v2943;
    T1 v2944;
    T1 v2945;
    T0 v2954;
    uint256 v2970;
    uint256 v2972;
    uint256 v2975;
    uint256 v2983;
    T3 v2995;
    T1 v3007;
    T4 v3012;
    T9 v3447;
    T2 v3574;
    T1 v3575;
    T1 v3576;
    bool v3589;
    T1 v3626;
    T9 v3988;
    T2 v4188;
    T1 v4189;
    T1 v4190;
    T3 v4206;
    uint256 v4207;
    bool v4209;
    uint256 v4216;
    uint256 v4218;
    T1 v4229;
    T4 v4235;
    T4 v4793;
    T11 v5070;
    T0 v5352;
    T2 v5361;
    T3 v5365;
    uint256 v5381;
    uint256 v5383;
    uint256 v5391;
    T1 v5407;
    T4 v5408;
    T12 v5611;
    T2 v5969;
    T1 v5970;
    T1 v5971;
    T3 v5983;
    T1 v5994;
    uint256 v5996;
    T4 v5997;
    T4 v6559;
    T13 v6693;
    T2 v7122;
    T1 v7123;
    T1 v7124;
    T3 v7136;
    uint256 v7147;
    uint256 v7151;
    uint256 v7157;
    T1 v7170;
    T4 v7174;
    T14 v7234;
    T14 v7775;
    T4 v8848;
    }
  function _reachi_2(T16 memory _a, Memory memory _Memory) internal  {
    _F51340[] memory _reachFrame;
    assembly ("memory-safe") {
      let _reachFp := mload(0x40)
      calldatacopy(_reachFp, calldatasize(), 1952)
      let _reachFa := add(_reachFp, 1952)
      mstore(_reachFa, 1)
      mstore(add(_reachFa, 32), _reachFp)
      mstore(0x40, add(_reachFa, 64))
      _reachFrame := _reachFa
      }
    _F51340 memory _f = _reachFrame[0];
    reachRequire((current_step == uint256(3)), uint256(24) /*'state check at ./CommercePolicy.verum:105:57:dot'*/);
    (T17 memory _svs) = abi.decode(current_svbs, (T17));
    _reachEnter(uint256(25) /*'locked'*/);
    emit _reach_e2(msg.sender, _a);
    reachRequire((((_a.elem0) == uint256(0)) || (current_time == (_a.elem0))), uint256(26) /*'time check at ./CommercePolicy.verum:105:57:dot'*/);
    if ((_a.elem1).which == _enum_T15.Desk_amend0_272) {
    _f.v2906 = (_a.elem1)._Desk_amend0_272;
    reachRequire((msg.value == uint256(0)), uint256(27) /*'(./CommercePolicy.verum:105:57:dot,[],"verify network token pay amount")'*/);
    reachRequire(((payable(msg.sender) == _svs.v2573)), uint256(28) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:175:64:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:180:91:application call to [unknown function] (defined at: ./CommercePolicy.verum:180:91:function exp)],Just "the `allowing` rule of Desk.amend")'*/);
    reachRequire(((_svs.v2628 == uint256(0))), uint256(29) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:177:6:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:180:91:application call to [unknown function] (defined at: ./CommercePolicy.verum:180:91:function exp)],Just "the mandate is not active")'*/);
    reachRequire((((_f.v2906.elem3) >= (_f.v2906.elem2))), uint256(30) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:178:6:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:180:91:application call to [unknown function] (defined at: ./CommercePolicy.verum:180:91:function exp)],Just "a price never falls")'*/);
    reachRequire((((_f.v2906.elem3) <= _svs.v2577)), uint256(31) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:179:6:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:180:91:application call to [unknown function] (defined at: ./CommercePolicy.verum:180:91:function exp)],Just "over the limit for an order")'*/);
    reachRequire((((unsafeSub((_f.v2906.elem3), (_f.v2906.elem2))) <= _svs.v2576)), uint256(32) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:180:6:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:180:91:application call to [unknown function] (defined at: ./CommercePolicy.verum:180:91:function exp)],Just "over the limit for a payment")'*/);
    _f.v2943 = __reachm_1Ref((_f.v2906.elem0));
    { T1 memory _fresh; _f.v2944 = _fresh; }
    _f.v2944._merchant = _svs.v2573;
    _f.v2944._pending = uint256(0);
    _f.v2944._price = uint256(0);
    _f.v2944._revision = uint256(0);
    _f.v2944._stage = uint256(0);
    _f.v2945 = (_f.v2943.which == _enum_T2.Some ? _f.v2943._Some : _f.v2944);
    reachRequire((((_f.v2945._stage) == uint256(1))), uint256(33) /*'(./CommercePolicy.verum:184:8:application,[at ./CommercePolicy.verum:180:91:application call to [unknown function] (defined at: ./CommercePolicy.verum:180:91:function exp)],Just "the order is not open")'*/);
    _f.v2954 = __reachm_0Ref((_f.v2945._merchant));
    reachRequire((((_f.v2954.which == _enum_T0.Some ? _f.v2954._Some : false))), uint256(34) /*'(./CommercePolicy.verum:185:8:application,[at ./CommercePolicy.verum:180:91:application call to [unknown function] (defined at: ./CommercePolicy.verum:180:91:function exp)],Just "the owner has not approved this merchant")'*/);
    reachRequire(((((_f.v2906.elem1) == (_f.v2945._revision)) ? ((_f.v2906.elem2) == (_f.v2945._price)) : false)), uint256(35) /*'(./CommercePolicy.verum:186:8:application,[at ./CommercePolicy.verum:180:91:application call to [unknown function] (defined at: ./CommercePolicy.verum:180:91:function exp)],Just "not the current revision")'*/);
    reachRequire((((_f.v2945._pending) == uint256(0))), uint256(36) /*'(./CommercePolicy.verum:187:8:application,[at ./CommercePolicy.verum:180:91:application call to [unknown function] (defined at: ./CommercePolicy.verum:180:91:function exp)],Just "an amendment is pending")'*/);
    reachRequire((((uint256(block.timestamp) >= _svs.v2581) ? (uint256(block.timestamp) < _svs.v2579) : false)), uint256(37) /*'(./CommercePolicy.verum:189:8:application,[at ./CommercePolicy.verum:180:91:application call to [unknown function] (defined at: ./CommercePolicy.verum:180:91:function exp)],Just "the mandate has expired")'*/);
    _f.v2970 = unsafeDiv((unsafeSub(uint256(block.timestamp), _svs.v2581)), _svs.v2578);
    _f.v2972 = (_f.v2970 == _svs.v2625) ? _svs.v2627 : uint256(0);
    _f.v2975 = unsafeSub((_f.v2906.elem3), (_f.v2945._price));
    reachRequire(((_f.v2975 <= (unsafeSub((unsafeSub(_svs.v2575, _svs.v2626)), _f.v2972)))), uint256(38) /*'(./CommercePolicy.verum:193:8:application,[at ./CommercePolicy.verum:180:91:application call to [unknown function] (defined at: ./CommercePolicy.verum:180:91:function exp)],Just "over the available budget")'*/);
    _f.v2983 = unsafeAdd(_svs.v2626, _f.v2975);
    _f.v2995 = __reachm_2Ref((_f.v2906.elem0));
    reachRequire(((((_f.v2995.which == _enum_T3.Some ? _f.v2995._Some : uint256(0))) == (_f.v2945._price))), uint256(39) /*'(./CommercePolicy.verum:198:8:application,[at ./CommercePolicy.verum:180:91:application call to [unknown function] (defined at: ./CommercePolicy.verum:180:91:function exp)],Just "the order holds its price")'*/);
    { T1 memory _fresh; _f.v3007 = _fresh; }
    _f.v3007._merchant = (_f.v2945._merchant);
    _f.v3007._pending = (unsafeAdd(_f.v2975, uint256(1)));
    _f.v3007._price = (_f.v2945._price);
    _f.v3007._revision = (_f.v2945._revision);
    _f.v3007._stage = (_f.v2945._stage);
    _reachm_1[(_f.v2906.elem0)].which = _enum_T2.Some;
    _reachm_1[(_f.v2906.elem0)]._Some = _f.v3007;
    
    _reachm_2[(_f.v2906.elem0)].which = _enum_T3.Some;
    _reachm_2[(_f.v2906.elem0)]._Some = (unsafeAdd((_f.v2945._price), _f.v2975));
    
    { T4 memory _fresh; _f.v3012 = _fresh; }
    _f.v3012._period = _f.v2970;
    _f.v3012._reserved = _f.v2983;
    _f.v3012._settled = _f.v2972;
    _f.v3012._status = _svs.v2628;
    _reachm_3[uint256(0)].which = _enum_T5.Some;
    _reachm_3[uint256(0)]._Some = _f.v3012;
    
    emit Log_book( _f.v2983,  _f.v2972,  _f.v2970,  _svs.v2628);
    emit _reach_oe_v2975( _f.v2975);
    _Memory._reachr_Desk_amend = _f.v2975;
    T19  memory _ja;
    _ja.elem0 = _svs.v2572;
    _ja.elem1 = _svs.v2573;
    _ja.elem2 = _svs.v2574;
    _ja.elem3 = _svs.v2575;
    _ja.elem4 = _svs.v2576;
    _ja.elem5 = _svs.v2577;
    _ja.elem6 = _svs.v2578;
    _ja.elem7 = _svs.v2579;
    _ja.elem8 = _svs.v2581;
    _ja.elem9 = _f.v2970;
    _ja.elem10 = _f.v2983;
    _ja.elem11 = _f.v2972;
    _ja.elem12 = _svs.v2628;
    _ja.elem13 = uint256(block.number);
    _reachl_1(_ja, _Memory);
    } else if ((_a.elem1).which == _enum_T15.Desk_applied0_272) {
    _f.v3447 = (_a.elem1)._Desk_applied0_272;
    reachRequire((msg.value == uint256(0)), uint256(40) /*'(./CommercePolicy.verum:105:57:dot,[],"verify network token pay amount")'*/);
    reachRequire(((payable(msg.sender) == _svs.v2573)), uint256(41) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:209:56:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:209:163:application call to [unknown function] (defined at: ./CommercePolicy.verum:209:163:function exp)],Just "the `allowing` rule of Desk.applied")'*/);
    _f.v3574 = __reachm_1Ref((_f.v3447.elem0));
    { T1 memory _fresh; _f.v3575 = _fresh; }
    _f.v3575._merchant = _svs.v2573;
    _f.v3575._pending = uint256(0);
    _f.v3575._price = uint256(0);
    _f.v3575._revision = uint256(0);
    _f.v3575._stage = uint256(0);
    _f.v3576 = (_f.v3574.which == _enum_T2.Some ? _f.v3574._Some : _f.v3575);
    reachRequire(((((_f.v3576._stage) == uint256(1)) ? ((_f.v3576._pending) > uint256(0)) : false)), uint256(42) /*'(./CommercePolicy.verum:211:8:application,[at ./CommercePolicy.verum:209:163:application call to [unknown function] (defined at: ./CommercePolicy.verum:209:163:function exp)],Just "no amendment is pending")'*/);
    if (((_f.v3576._revision) < uint256(115792089237316195423570985008687907853269984665640564039457584007913129639935))) {
      _f.v3589 = ((_f.v3576._price) <= (unsafeSub(uint256(115792089237316195423570985008687907853269984665640564039457584007913129639935), (_f.v3576._pending))));
      }
    else {
      _f.v3589 = false;
      }
    reachRequire((_f.v3589), uint256(43) /*'(./CommercePolicy.verum:212:8:application,[at ./CommercePolicy.verum:209:163:application call to [unknown function] (defined at: ./CommercePolicy.verum:209:163:function exp)],Just "they fit")'*/);
    reachRequire((((_f.v3447.elem1) == (unsafeAdd((_f.v3576._revision), uint256(1))))), uint256(44) /*'(./CommercePolicy.verum:213:8:application,[at ./CommercePolicy.verum:209:163:application call to [unknown function] (defined at: ./CommercePolicy.verum:209:163:function exp)],Just "not the next revision")'*/);
    reachRequire((((_f.v3447.elem2) == (unsafeAdd((_f.v3576._price), (unsafeSub((_f.v3576._pending), uint256(1))))))), uint256(45) /*'(./CommercePolicy.verum:214:8:application,[at ./CommercePolicy.verum:209:163:application call to [unknown function] (defined at: ./CommercePolicy.verum:209:163:function exp)],Just "not the agreed price")'*/);
    { T1 memory _fresh; _f.v3626 = _fresh; }
    _f.v3626._merchant = (_f.v3576._merchant);
    _f.v3626._pending = uint256(0);
    _f.v3626._price = (_f.v3447.elem2);
    _f.v3626._revision = (_f.v3447.elem1);
    _f.v3626._stage = (_f.v3576._stage);
    _reachm_1[(_f.v3447.elem0)].which = _enum_T2.Some;
    _reachm_1[(_f.v3447.elem0)]._Some = _f.v3626;
    
    emit _reach_oe_v3628( (false));
    _Memory._reachr_Desk_applied = (false);
    T19  memory _ja;
    _ja.elem0 = _svs.v2572;
    _ja.elem1 = _svs.v2573;
    _ja.elem2 = _svs.v2574;
    _ja.elem3 = _svs.v2575;
    _ja.elem4 = _svs.v2576;
    _ja.elem5 = _svs.v2577;
    _ja.elem6 = _svs.v2578;
    _ja.elem7 = _svs.v2579;
    _ja.elem8 = _svs.v2581;
    _ja.elem9 = _svs.v2625;
    _ja.elem10 = _svs.v2626;
    _ja.elem11 = _svs.v2627;
    _ja.elem12 = _svs.v2628;
    _ja.elem13 = uint256(block.number);
    _reachl_1(_ja, _Memory);
    } else if ((_a.elem1).which == _enum_T15.Desk_failed0_272) {
    _f.v3988 = (_a.elem1)._Desk_failed0_272;
    reachRequire((msg.value == uint256(0)), uint256(46) /*'(./CommercePolicy.verum:105:57:dot,[],"verify network token pay amount")'*/);
    reachRequire(((payable(msg.sender) == _svs.v2573)), uint256(47) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:223:55:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:223:161:application call to [unknown function] (defined at: ./CommercePolicy.verum:223:161:function exp)],Just "the `allowing` rule of Desk.failed")'*/);
    _f.v4188 = __reachm_1Ref((_f.v3988.elem0));
    { T1 memory _fresh; _f.v4189 = _fresh; }
    _f.v4189._merchant = _svs.v2573;
    _f.v4189._pending = uint256(0);
    _f.v4189._price = uint256(0);
    _f.v4189._revision = uint256(0);
    _f.v4189._stage = uint256(0);
    _f.v4190 = (_f.v4188.which == _enum_T2.Some ? _f.v4188._Some : _f.v4189);
    reachRequire(((((_f.v4190._stage) == uint256(1)) ? ((_f.v4190._pending) > uint256(0)) : false)), uint256(48) /*'(./CommercePolicy.verum:225:8:application,[at ./CommercePolicy.verum:223:161:application call to [unknown function] (defined at: ./CommercePolicy.verum:223:161:function exp)],Just "no amendment is pending")'*/);
    reachRequire(((((_f.v3988.elem1) == (_f.v4190._revision)) ? ((_f.v3988.elem2) == (_f.v4190._price)) : false)), uint256(49) /*'(./CommercePolicy.verum:226:8:application,[at ./CommercePolicy.verum:223:161:application call to [unknown function] (defined at: ./CommercePolicy.verum:223:161:function exp)],Just "the order has changed")'*/);
    _f.v4206 = __reachm_2Ref((_f.v3988.elem0));
    _f.v4207 = (_f.v4206.which == _enum_T3.Some ? _f.v4206._Some : uint256(0));
    if ((_f.v4207 <= _svs.v2626)) {
      _f.v4209 = ((unsafeSub((_f.v4190._pending), uint256(1))) <= _f.v4207);
      }
    else {
      _f.v4209 = false;
      }
    reachRequire((_f.v4209), uint256(50) /*'(./CommercePolicy.verum:228:8:application,[at ./CommercePolicy.verum:223:161:application call to [unknown function] (defined at: ./CommercePolicy.verum:223:161:function exp)],Just "the order holds the supplement")'*/);
    _f.v4216 = unsafeSub((_f.v4190._pending), uint256(1));
    _f.v4218 = unsafeSub(_svs.v2626, _f.v4216);
    { T1 memory _fresh; _f.v4229 = _fresh; }
    _f.v4229._merchant = (_f.v4190._merchant);
    _f.v4229._pending = uint256(0);
    _f.v4229._price = (_f.v4190._price);
    _f.v4229._revision = (_f.v4190._revision);
    _f.v4229._stage = (_f.v4190._stage);
    _reachm_1[(_f.v3988.elem0)].which = _enum_T2.Some;
    _reachm_1[(_f.v3988.elem0)]._Some = _f.v4229;
    
    _reachm_2[(_f.v3988.elem0)].which = _enum_T3.Some;
    _reachm_2[(_f.v3988.elem0)]._Some = (unsafeSub(_f.v4207, _f.v4216));
    
    { T4 memory _fresh; _f.v4235 = _fresh; }
    _f.v4235._period = _svs.v2625;
    _f.v4235._reserved = _f.v4218;
    _f.v4235._settled = _svs.v2627;
    _f.v4235._status = _svs.v2628;
    _reachm_3[uint256(0)].which = _enum_T5.Some;
    _reachm_3[uint256(0)]._Some = _f.v4235;
    
    emit Log_book( _f.v4218,  _svs.v2627,  _svs.v2625,  _svs.v2628);
    emit _reach_oe_v4237( (false));
    _Memory._reachr_Desk_failed = (false);
    T19  memory _ja;
    _ja.elem0 = _svs.v2572;
    _ja.elem1 = _svs.v2573;
    _ja.elem2 = _svs.v2574;
    _ja.elem3 = _svs.v2575;
    _ja.elem4 = _svs.v2576;
    _ja.elem5 = _svs.v2577;
    _ja.elem6 = _svs.v2578;
    _ja.elem7 = _svs.v2579;
    _ja.elem8 = _svs.v2581;
    _ja.elem9 = _svs.v2625;
    _ja.elem10 = _f.v4218;
    _ja.elem11 = _svs.v2627;
    _ja.elem12 = _svs.v2628;
    _ja.elem13 = uint256(block.number);
    _reachl_1(_ja, _Memory);
    } else if ((_a.elem1).which == _enum_T15.Desk_freeze0_272) {
    reachRequire((msg.value == uint256(0)), uint256(51) /*'(./CommercePolicy.verum:105:57:dot,[],"verify network token pay amount")'*/);
    reachRequire(((payable(msg.sender) == _svs.v2573)), uint256(52) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:129:33:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:130:92:application call to [unknown function] (defined at: ./CommercePolicy.verum:130:92:function exp)],Just "the `allowing` rule of Desk.freeze")'*/);
    reachRequire(((_svs.v2628 == uint256(0))), uint256(53) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:130:6:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:130:92:application call to [unknown function] (defined at: ./CommercePolicy.verum:130:92:function exp)],Just "not active")'*/);
    { T4 memory _fresh; _f.v4793 = _fresh; }
    _f.v4793._period = _svs.v2625;
    _f.v4793._reserved = _svs.v2626;
    _f.v4793._settled = _svs.v2627;
    _f.v4793._status = uint256(1);
    _reachm_3[uint256(0)].which = _enum_T5.Some;
    _reachm_3[uint256(0)]._Some = _f.v4793;
    
    emit Log_book( _svs.v2626,  _svs.v2627,  _svs.v2625,  (uint256(1)));
    emit _reach_oe_v4796( (false));
    _Memory._reachr_Desk_freeze = (false);
    T19  memory _ja;
    _ja.elem0 = _svs.v2572;
    _ja.elem1 = _svs.v2573;
    _ja.elem2 = _svs.v2574;
    _ja.elem3 = _svs.v2575;
    _ja.elem4 = _svs.v2576;
    _ja.elem5 = _svs.v2577;
    _ja.elem6 = _svs.v2578;
    _ja.elem7 = _svs.v2579;
    _ja.elem8 = _svs.v2581;
    _ja.elem9 = _svs.v2625;
    _ja.elem10 = _svs.v2626;
    _ja.elem11 = _svs.v2627;
    _ja.elem12 = uint256(1);
    _ja.elem13 = uint256(block.number);
    _reachl_1(_ja, _Memory);
    } else if ((_a.elem1).which == _enum_T15.Desk_open0_272) {
    _f.v5070 = (_a.elem1)._Desk_open0_272;
    reachRequire((msg.value == uint256(0)), uint256(54) /*'(./CommercePolicy.verum:105:57:dot,[],"verify network token pay amount")'*/);
    reachRequire(((payable(msg.sender) == _svs.v2573)), uint256(55) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:147:59:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:154:70:application call to [unknown function] (defined at: ./CommercePolicy.verum:154:70:function exp)],Just "the `allowing` rule of Desk.open")'*/);
    reachRequire(((_svs.v2628 == uint256(0))), uint256(56) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:149:6:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:154:70:application call to [unknown function] (defined at: ./CommercePolicy.verum:154:70:function exp)],Just "the mandate is not active")'*/);
    _f.v5352 = __reachm_0Ref((_f.v5070.elem1));
    reachRequire((((_f.v5352.which == _enum_T0.Some ? _f.v5352._Some : false))), uint256(57) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:150:6:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:154:70:application call to [unknown function] (defined at: ./CommercePolicy.verum:154:70:function exp)],Just "the owner has not approved this merchant")'*/);
    reachRequire((((_f.v5070.elem2) == _svs.v2574)), uint256(58) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:151:6:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:154:70:application call to [unknown function] (defined at: ./CommercePolicy.verum:154:70:function exp)],Just "not the approved service")'*/);
    reachRequire(((((_f.v5070.elem3) > uint256(0)) ? ((_f.v5070.elem3) <= _svs.v2576) : false)), uint256(59) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:152:6:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:154:70:application call to [unknown function] (defined at: ./CommercePolicy.verum:154:70:function exp)],Just "over the limit for a payment")'*/);
    _f.v5361 = __reachm_1Ref((_f.v5070.elem0));
    reachRequire((((uint256(_f.v5361.which)) == uint256(0))), uint256(60) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:153:6:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:154:70:application call to [unknown function] (defined at: ./CommercePolicy.verum:154:70:function exp)],Just "this order exists")'*/);
    _f.v5365 = __reachm_2Ref((_f.v5070.elem0));
    reachRequire((((uint256(_f.v5365.which)) == uint256(0))), uint256(61) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:154:6:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:154:70:application call to [unknown function] (defined at: ./CommercePolicy.verum:154:70:function exp)],Just "this order holds nothing yet")'*/);
    reachRequire((((uint256(block.timestamp) >= _svs.v2581) ? (uint256(block.timestamp) < _svs.v2579) : false)), uint256(62) /*'(./CommercePolicy.verum:158:8:application,[at ./CommercePolicy.verum:154:70:application call to [unknown function] (defined at: ./CommercePolicy.verum:154:70:function exp)],Just "the mandate has expired")'*/);
    _f.v5381 = unsafeDiv((unsafeSub(uint256(block.timestamp), _svs.v2581)), _svs.v2578);
    _f.v5383 = (_f.v5381 == _svs.v2625) ? _svs.v2627 : uint256(0);
    reachRequire((((_f.v5070.elem3) <= (unsafeSub((unsafeSub(_svs.v2575, _svs.v2626)), _f.v5383)))), uint256(63) /*'(./CommercePolicy.verum:161:8:application,[at ./CommercePolicy.verum:154:70:application call to [unknown function] (defined at: ./CommercePolicy.verum:154:70:function exp)],Just "over the available budget")'*/);
    _f.v5391 = unsafeAdd(_svs.v2626, (_f.v5070.elem3));
    { T1 memory _fresh; _f.v5407 = _fresh; }
    _f.v5407._merchant = (_f.v5070.elem1);
    _f.v5407._pending = uint256(0);
    _f.v5407._price = (_f.v5070.elem3);
    _f.v5407._revision = uint256(0);
    _f.v5407._stage = uint256(1);
    _reachm_1[(_f.v5070.elem0)].which = _enum_T2.Some;
    _reachm_1[(_f.v5070.elem0)]._Some = _f.v5407;
    
    _reachm_2[(_f.v5070.elem0)].which = _enum_T3.Some;
    _reachm_2[(_f.v5070.elem0)]._Some = (_f.v5070.elem3);
    
    { T4 memory _fresh; _f.v5408 = _fresh; }
    _f.v5408._period = _f.v5381;
    _f.v5408._reserved = _f.v5391;
    _f.v5408._settled = _f.v5383;
    _f.v5408._status = _svs.v2628;
    _reachm_3[uint256(0)].which = _enum_T5.Some;
    _reachm_3[uint256(0)]._Some = _f.v5408;
    
    emit Log_book( _f.v5391,  _f.v5383,  _f.v5381,  _svs.v2628);
    emit _reach_oe_v5410( (false));
    _Memory._reachr_Desk_open = (false);
    T19  memory _ja;
    _ja.elem0 = _svs.v2572;
    _ja.elem1 = _svs.v2573;
    _ja.elem2 = _svs.v2574;
    _ja.elem3 = _svs.v2575;
    _ja.elem4 = _svs.v2576;
    _ja.elem5 = _svs.v2577;
    _ja.elem6 = _svs.v2578;
    _ja.elem7 = _svs.v2579;
    _ja.elem8 = _svs.v2581;
    _ja.elem9 = _f.v5381;
    _ja.elem10 = _f.v5391;
    _ja.elem11 = _f.v5383;
    _ja.elem12 = _svs.v2628;
    _ja.elem13 = uint256(block.number);
    _reachl_1(_ja, _Memory);
    } else if ((_a.elem1).which == _enum_T15.Desk_refund0_272) {
    _f.v5611 = (_a.elem1)._Desk_refund0_272;
    reachRequire((msg.value == uint256(0)), uint256(64) /*'(./CommercePolicy.verum:105:57:dot,[],"verify network token pay amount")'*/);
    reachRequire(((payable(msg.sender) == _svs.v2573)), uint256(65) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:264:43:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:264:149:application call to [unknown function] (defined at: ./CommercePolicy.verum:264:149:function exp)],Just "the `allowing` rule of Desk.refund")'*/);
    _f.v5969 = __reachm_1Ref((_f.v5611.elem0));
    { T1 memory _fresh; _f.v5970 = _fresh; }
    _f.v5970._merchant = _svs.v2573;
    _f.v5970._pending = uint256(0);
    _f.v5970._price = uint256(0);
    _f.v5970._revision = uint256(0);
    _f.v5970._stage = uint256(0);
    _f.v5971 = (_f.v5969.which == _enum_T2.Some ? _f.v5969._Some : _f.v5970);
    reachRequire((((_f.v5971._stage) == uint256(1))), uint256(66) /*'(./CommercePolicy.verum:266:8:application,[at ./CommercePolicy.verum:264:149:application call to [unknown function] (defined at: ./CommercePolicy.verum:264:149:function exp)],Just "the order is not open")'*/);
    reachRequire((((_f.v5971._pending) == uint256(0))), uint256(67) /*'(./CommercePolicy.verum:267:8:application,[at ./CommercePolicy.verum:264:149:application call to [unknown function] (defined at: ./CommercePolicy.verum:264:149:function exp)],Just "an amendment is pending")'*/);
    _f.v5983 = __reachm_2Ref((_f.v5611.elem0));
    reachRequire(((((_f.v5611.elem1) == (_f.v5971._price)) ? (((_f.v5983.which == _enum_T3.Some ? _f.v5983._Some : uint256(0))) == (_f.v5971._price)) : false)), uint256(68) /*'(./CommercePolicy.verum:268:8:application,[at ./CommercePolicy.verum:264:149:application call to [unknown function] (defined at: ./CommercePolicy.verum:264:149:function exp)],Just "not the price of the order")'*/);
    reachRequire((((_f.v5611.elem1) <= _svs.v2626)), uint256(69) /*'(./CommercePolicy.verum:269:8:application,[at ./CommercePolicy.verum:264:149:application call to [unknown function] (defined at: ./CommercePolicy.verum:264:149:function exp)],Just "it was reserved")'*/);
    { T1 memory _fresh; _f.v5994 = _fresh; }
    _f.v5994._merchant = (_f.v5971._merchant);
    _f.v5994._pending = uint256(0);
    _f.v5994._price = (_f.v5971._price);
    _f.v5994._revision = (_f.v5971._revision);
    _f.v5994._stage = uint256(3);
    _reachm_1[(_f.v5611.elem0)].which = _enum_T2.Some;
    _reachm_1[(_f.v5611.elem0)]._Some = _f.v5994;
    
    delete _reachm_2[(_f.v5611.elem0)];
    _f.v5996 = unsafeSub(_svs.v2626, (_f.v5611.elem1));
    { T4 memory _fresh; _f.v5997 = _fresh; }
    _f.v5997._period = _svs.v2625;
    _f.v5997._reserved = _f.v5996;
    _f.v5997._settled = _svs.v2627;
    _f.v5997._status = _svs.v2628;
    _reachm_3[uint256(0)].which = _enum_T5.Some;
    _reachm_3[uint256(0)]._Some = _f.v5997;
    
    emit Log_book( _f.v5996,  _svs.v2627,  _svs.v2625,  _svs.v2628);
    emit _reach_oe_v6001( (false));
    _Memory._reachr_Desk_refund = (false);
    T19  memory _ja;
    _ja.elem0 = _svs.v2572;
    _ja.elem1 = _svs.v2573;
    _ja.elem2 = _svs.v2574;
    _ja.elem3 = _svs.v2575;
    _ja.elem4 = _svs.v2576;
    _ja.elem5 = _svs.v2577;
    _ja.elem6 = _svs.v2578;
    _ja.elem7 = _svs.v2579;
    _ja.elem8 = _svs.v2581;
    _ja.elem9 = _svs.v2625;
    _ja.elem10 = _f.v5996;
    _ja.elem11 = _svs.v2627;
    _ja.elem12 = _svs.v2628;
    _ja.elem13 = uint256(block.number);
    _reachl_1(_ja, _Memory);
    } else if ((_a.elem1).which == _enum_T15.Desk_revoke0_272) {
    reachRequire((msg.value == uint256(0)), uint256(70) /*'(./CommercePolicy.verum:105:57:dot,[],"verify network token pay amount")'*/);
    reachRequire(((payable(msg.sender) == _svs.v2573)), uint256(71) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:137:33:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:138:97:application call to [unknown function] (defined at: ./CommercePolicy.verum:138:97:function exp)],Just "the `allowing` rule of Desk.revoke")'*/);
    reachRequire((((_svs.v2628 == uint256(2)) ? false : true)), uint256(72) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:138:6:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:138:97:application call to [unknown function] (defined at: ./CommercePolicy.verum:138:97:function exp)],Just "revoked before")'*/);
    { T4 memory _fresh; _f.v6559 = _fresh; }
    _f.v6559._period = _svs.v2625;
    _f.v6559._reserved = _svs.v2626;
    _f.v6559._settled = _svs.v2627;
    _f.v6559._status = uint256(2);
    _reachm_3[uint256(0)].which = _enum_T5.Some;
    _reachm_3[uint256(0)]._Some = _f.v6559;
    
    emit Log_book( _svs.v2626,  _svs.v2627,  _svs.v2625,  (uint256(2)));
    emit _reach_oe_v6562( (false));
    _Memory._reachr_Desk_revoke = (false);
    T19  memory _ja;
    _ja.elem0 = _svs.v2572;
    _ja.elem1 = _svs.v2573;
    _ja.elem2 = _svs.v2574;
    _ja.elem3 = _svs.v2575;
    _ja.elem4 = _svs.v2576;
    _ja.elem5 = _svs.v2577;
    _ja.elem6 = _svs.v2578;
    _ja.elem7 = _svs.v2579;
    _ja.elem8 = _svs.v2581;
    _ja.elem9 = _svs.v2625;
    _ja.elem10 = _svs.v2626;
    _ja.elem11 = _svs.v2627;
    _ja.elem12 = uint256(2);
    _ja.elem13 = uint256(block.number);
    _reachl_1(_ja, _Memory);
    } else if ((_a.elem1).which == _enum_T15.Desk_settle0_272) {
    _f.v6693 = (_a.elem1)._Desk_settle0_272;
    reachRequire((msg.value == uint256(0)), uint256(73) /*'(./CommercePolicy.verum:105:57:dot,[],"verify network token pay amount")'*/);
    reachRequire(((payable(msg.sender) == _svs.v2573)), uint256(74) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:240:52:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:241:121:application call to [unknown function] (defined at: ./CommercePolicy.verum:241:121:function exp)],Just "the `allowing` rule of Desk.settle")'*/);
    reachRequire((((_svs.v2628 == uint256(0)) ? true : (_f.v6693.elem2))), uint256(75) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:241:6:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:241:121:application call to [unknown function] (defined at: ./CommercePolicy.verum:241:121:function exp)],Just "only the owner settles now")'*/);
    _f.v7122 = __reachm_1Ref((_f.v6693.elem0));
    { T1 memory _fresh; _f.v7123 = _fresh; }
    _f.v7123._merchant = _svs.v2573;
    _f.v7123._pending = uint256(0);
    _f.v7123._price = uint256(0);
    _f.v7123._revision = uint256(0);
    _f.v7123._stage = uint256(0);
    _f.v7124 = (_f.v7122.which == _enum_T2.Some ? _f.v7122._Some : _f.v7123);
    reachRequire((((_f.v7124._stage) == uint256(1))), uint256(76) /*'(./CommercePolicy.verum:244:8:application,[at ./CommercePolicy.verum:241:121:application call to [unknown function] (defined at: ./CommercePolicy.verum:241:121:function exp)],Just "the order is not open")'*/);
    reachRequire((((_f.v7124._pending) == uint256(0))), uint256(77) /*'(./CommercePolicy.verum:245:8:application,[at ./CommercePolicy.verum:241:121:application call to [unknown function] (defined at: ./CommercePolicy.verum:241:121:function exp)],Just "an amendment is pending")'*/);
    _f.v7136 = __reachm_2Ref((_f.v6693.elem0));
    reachRequire(((((_f.v6693.elem1) == (_f.v7124._price)) ? (((_f.v7136.which == _enum_T3.Some ? _f.v7136._Some : uint256(0))) == (_f.v7124._price)) : false)), uint256(78) /*'(./CommercePolicy.verum:246:8:application,[at ./CommercePolicy.verum:241:121:application call to [unknown function] (defined at: ./CommercePolicy.verum:241:121:function exp)],Just "not the price of the order")'*/);
    reachRequire((((_f.v6693.elem1) <= _svs.v2626)), uint256(79) /*'(./CommercePolicy.verum:247:8:application,[at ./CommercePolicy.verum:241:121:application call to [unknown function] (defined at: ./CommercePolicy.verum:241:121:function exp)],Just "it was reserved")'*/);
    reachRequire(((uint256(block.timestamp) >= _svs.v2581)), uint256(80) /*'(./CommercePolicy.verum:249:8:application,[at ./CommercePolicy.verum:241:121:application call to [unknown function] (defined at: ./CommercePolicy.verum:241:121:function exp)],Just "after the start")'*/);
    _f.v7147 = unsafeDiv((unsafeSub(uint256(block.timestamp), _svs.v2581)), _svs.v2578);
    _f.v7151 = unsafeSub(_svs.v2626, (_f.v6693.elem1));
    _f.v7157 = unsafeAdd(((_f.v7147 == _svs.v2625) ? _svs.v2627 : uint256(0)), (_f.v6693.elem1));
    { T1 memory _fresh; _f.v7170 = _fresh; }
    _f.v7170._merchant = (_f.v7124._merchant);
    _f.v7170._pending = uint256(0);
    _f.v7170._price = (_f.v7124._price);
    _f.v7170._revision = (_f.v7124._revision);
    _f.v7170._stage = uint256(2);
    _reachm_1[(_f.v6693.elem0)].which = _enum_T2.Some;
    _reachm_1[(_f.v6693.elem0)]._Some = _f.v7170;
    
    delete _reachm_2[(_f.v6693.elem0)];
    { T4 memory _fresh; _f.v7174 = _fresh; }
    _f.v7174._period = _f.v7147;
    _f.v7174._reserved = _f.v7151;
    _f.v7174._settled = _f.v7157;
    _f.v7174._status = _svs.v2628;
    _reachm_3[uint256(0)].which = _enum_T5.Some;
    _reachm_3[uint256(0)]._Some = _f.v7174;
    
    emit Log_book( _f.v7151,  _f.v7157,  _f.v7147,  _svs.v2628);
    emit _reach_oe_v7179( (false));
    _Memory._reachr_Desk_settle = (false);
    T19  memory _ja;
    _ja.elem0 = _svs.v2572;
    _ja.elem1 = _svs.v2573;
    _ja.elem2 = _svs.v2574;
    _ja.elem3 = _svs.v2575;
    _ja.elem4 = _svs.v2576;
    _ja.elem5 = _svs.v2577;
    _ja.elem6 = _svs.v2578;
    _ja.elem7 = _svs.v2579;
    _ja.elem8 = _svs.v2581;
    _ja.elem9 = _f.v7147;
    _ja.elem10 = _f.v7151;
    _ja.elem11 = _f.v7157;
    _ja.elem12 = _svs.v2628;
    _ja.elem13 = uint256(block.number);
    _reachl_1(_ja, _Memory);
    } else if ((_a.elem1).which == _enum_T15.Owner_approveMerchant0_272) {
    _f.v7234 = (_a.elem1)._Owner_approveMerchant0_272;
    reachRequire((msg.value == uint256(0)), uint256(81) /*'(./CommercePolicy.verum:105:57:dot,[],"verify network token pay amount")'*/);
    reachRequire(((payable(msg.sender) == _svs.v2572)), uint256(82) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:111:44:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:111:161:application call to [unknown function] (defined at: ./CommercePolicy.verum:111:161:function exp)],Just "the `allowing` rule of Owner.approveMerchant")'*/);
    _reachm_0[(_f.v7234.elem0)].which = _enum_T0.Some;
    _reachm_0[(_f.v7234.elem0)]._Some = true;
    
    emit _reach_oe_v7739( (false));
    _Memory._reachr_Owner_approveMerchant = (false);
    T19  memory _ja;
    _ja.elem0 = _svs.v2572;
    _ja.elem1 = _svs.v2573;
    _ja.elem2 = _svs.v2574;
    _ja.elem3 = _svs.v2575;
    _ja.elem4 = _svs.v2576;
    _ja.elem5 = _svs.v2577;
    _ja.elem6 = _svs.v2578;
    _ja.elem7 = _svs.v2579;
    _ja.elem8 = _svs.v2581;
    _ja.elem9 = _svs.v2625;
    _ja.elem10 = _svs.v2626;
    _ja.elem11 = _svs.v2627;
    _ja.elem12 = _svs.v2628;
    _ja.elem13 = uint256(block.number);
    _reachl_1(_ja, _Memory);
    } else if ((_a.elem1).which == _enum_T15.Owner_removeMerchant0_272) {
    _f.v7775 = (_a.elem1)._Owner_removeMerchant0_272;
    reachRequire((msg.value == uint256(0)), uint256(83) /*'(./CommercePolicy.verum:105:57:dot,[],"verify network token pay amount")'*/);
    reachRequire(((payable(msg.sender) == _svs.v2572)), uint256(84) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:116:43:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:116:159:application call to [unknown function] (defined at: ./CommercePolicy.verum:116:159:function exp)],Just "the `allowing` rule of Owner.removeMerchant")'*/);
    delete _reachm_0[(_f.v7775.elem0)];
    emit _reach_oe_v8294( (false));
    _Memory._reachr_Owner_removeMerchant = (false);
    T19  memory _ja;
    _ja.elem0 = _svs.v2572;
    _ja.elem1 = _svs.v2573;
    _ja.elem2 = _svs.v2574;
    _ja.elem3 = _svs.v2575;
    _ja.elem4 = _svs.v2576;
    _ja.elem5 = _svs.v2577;
    _ja.elem6 = _svs.v2578;
    _ja.elem7 = _svs.v2579;
    _ja.elem8 = _svs.v2581;
    _ja.elem9 = _svs.v2625;
    _ja.elem10 = _svs.v2626;
    _ja.elem11 = _svs.v2627;
    _ja.elem12 = _svs.v2628;
    _ja.elem13 = uint256(block.number);
    _reachl_1(_ja, _Memory);
    } else if ((_a.elem1).which == _enum_T15.Owner_unfreeze0_272) {
    reachRequire((msg.value == uint256(0)), uint256(85) /*'(./CommercePolicy.verum:105:57:dot,[],"verify network token pay amount")'*/);
    reachRequire(((payable(msg.sender) == _svs.v2572)), uint256(86) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:121:36:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:122:92:application call to [unknown function] (defined at: ./CommercePolicy.verum:122:92:function exp)],Just "the `allowing` rule of Owner.unfreeze")'*/);
    reachRequire(((_svs.v2628 == uint256(1))), uint256(87) /*'(reach standard library:57:5:application,[at ./CommercePolicy.verum:122:6:application call to "check" (defined at: reach standard library:49:32:function exp),at ./CommercePolicy.verum:122:92:application call to [unknown function] (defined at: ./CommercePolicy.verum:122:92:function exp)],Just "not frozen")'*/);
    { T4 memory _fresh; _f.v8848 = _fresh; }
    _f.v8848._period = _svs.v2625;
    _f.v8848._reserved = _svs.v2626;
    _f.v8848._settled = _svs.v2627;
    _f.v8848._status = uint256(0);
    _reachm_3[uint256(0)].which = _enum_T5.Some;
    _reachm_3[uint256(0)]._Some = _f.v8848;
    
    emit Log_book( _svs.v2626,  _svs.v2627,  _svs.v2625,  (uint256(0)));
    emit _reach_oe_v8851( (false));
    _Memory._reachr_Owner_unfreeze = (false);
    T19  memory _ja;
    _ja.elem0 = _svs.v2572;
    _ja.elem1 = _svs.v2573;
    _ja.elem2 = _svs.v2574;
    _ja.elem3 = _svs.v2575;
    _ja.elem4 = _svs.v2576;
    _ja.elem5 = _svs.v2577;
    _ja.elem6 = _svs.v2578;
    _ja.elem7 = _svs.v2579;
    _ja.elem8 = _svs.v2581;
    _ja.elem9 = _svs.v2625;
    _ja.elem10 = _svs.v2626;
    _ja.elem11 = _svs.v2627;
    _ja.elem12 = uint256(0);
    _ja.elem13 = uint256(block.number);
    _reachl_1(_ja, _Memory);
    }
    }
  function _reachl_1(T19 memory _a, Memory memory _Memory) internal  {
    T17 memory nsvs;
    nsvs.v2572 = _a.elem0;
    nsvs.v2573 = _a.elem1;
    nsvs.v2574 = _a.elem2;
    nsvs.v2575 = _a.elem3;
    nsvs.v2576 = _a.elem4;
    nsvs.v2577 = _a.elem5;
    nsvs.v2578 = _a.elem6;
    nsvs.v2579 = _a.elem7;
    nsvs.v2581 = _a.elem8;
    nsvs.v2625 = _a.elem9;
    nsvs.v2626 = _a.elem10;
    nsvs.v2627 = _a.elem11;
    nsvs.v2628 = _a.elem12;
    current_step = uint256(3);
    current_time = uint256(block.number);
    current_svbs = abi.encode(nsvs);
    _reachLeave();
    }
  function Desk_amend(bytes32 v51235, uint256 v51236, uint256 v51237, uint256 v51238) external payable returns (uint256) {
    Memory memory _Memory;
    T8  memory _ja;
    _ja.elem0 = v51235;
    _ja.elem1 = v51236;
    _ja.elem2 = v51237;
    _ja.elem3 = v51238;
    _reacha_Desk_amend(_ja, _Memory);
    return _Memory._reachr_Desk_amend;
    }
  function Desk_applied(bytes32 v51246, uint256 v51247, uint256 v51248) external payable returns (bool) {
    Memory memory _Memory;
    T9  memory _ja;
    _ja.elem0 = v51246;
    _ja.elem1 = v51247;
    _ja.elem2 = v51248;
    _reacha_Desk_applied(_ja, _Memory);
    return _Memory._reachr_Desk_applied;
    }
  function Desk_failed(bytes32 v51256, uint256 v51257, uint256 v51258) external payable returns (bool) {
    Memory memory _Memory;
    T9  memory _ja;
    _ja.elem0 = v51256;
    _ja.elem1 = v51257;
    _ja.elem2 = v51258;
    _reacha_Desk_failed(_ja, _Memory);
    return _Memory._reachr_Desk_failed;
    }
  function Desk_freeze() external payable returns (bool) {
    Memory memory _Memory;
    bool  _ja;
    _reacha_Desk_freeze(_ja, _Memory);
    return _Memory._reachr_Desk_freeze;
    }
  function Desk_open(bytes32 v51271, address payable v51272, bytes32 v51273, uint256 v51274) external payable returns (bool) {
    Memory memory _Memory;
    T11  memory _ja;
    _ja.elem0 = v51271;
    _ja.elem1 = v51272;
    _ja.elem2 = v51273;
    _ja.elem3 = v51274;
    _reacha_Desk_open(_ja, _Memory);
    return _Memory._reachr_Desk_open;
    }
  function Desk_refund(bytes32 v51281, uint256 v51282) external payable returns (bool) {
    Memory memory _Memory;
    T12  memory _ja;
    _ja.elem0 = v51281;
    _ja.elem1 = v51282;
    _reacha_Desk_refund(_ja, _Memory);
    return _Memory._reachr_Desk_refund;
    }
  function Desk_revoke() external payable returns (bool) {
    Memory memory _Memory;
    bool  _ja;
    _reacha_Desk_revoke(_ja, _Memory);
    return _Memory._reachr_Desk_revoke;
    }
  function Desk_settle(bytes32 v51294, uint256 v51295, bool v51296) external payable returns (bool) {
    Memory memory _Memory;
    T13  memory _ja;
    _ja.elem0 = v51294;
    _ja.elem1 = v51295;
    _ja.elem2 = v51296;
    _reacha_Desk_settle(_ja, _Memory);
    return _Memory._reachr_Desk_settle;
    }
  function Mandate_book() external view returns (T6 memory) {
    Memory memory _Memory;
    bool  _ja;
    _reacha_Mandate_book(_ja, _Memory);
    return _Memory._reachr_Mandate_book;
    }
  function Mandate_budget() external view returns (uint256) {
    Memory memory _Memory;
    bool  _ja;
    _reacha_Mandate_budget(_ja, _Memory);
    return _Memory._reachr_Mandate_budget;
    }
  function Mandate_desk() external view returns (address payable) {
    Memory memory _Memory;
    bool  _ja;
    _reacha_Mandate_desk(_ja, _Memory);
    return _Memory._reachr_Mandate_desk;
    }
  function Mandate_expiry() external view returns (uint256) {
    Memory memory _Memory;
    bool  _ja;
    _reacha_Mandate_expiry(_ja, _Memory);
    return _Memory._reachr_Mandate_expiry;
    }
  function Mandate_maxOrder() external view returns (uint256) {
    Memory memory _Memory;
    bool  _ja;
    _reacha_Mandate_maxOrder(_ja, _Memory);
    return _Memory._reachr_Mandate_maxOrder;
    }
  function Mandate_maxPayment() external view returns (uint256) {
    Memory memory _Memory;
    bool  _ja;
    _reacha_Mandate_maxPayment(_ja, _Memory);
    return _Memory._reachr_Mandate_maxPayment;
    }
  function Mandate_merchant(address payable v51220) external view returns (bool) {
    Memory memory _Memory;
    _reacha_Mandate_merchant(v51220, _Memory);
    return _Memory._reachr_Mandate_merchant;
    }
  function Mandate_order(bytes32 v51224) external view returns (T7 memory) {
    Memory memory _Memory;
    _reacha_Mandate_order(v51224, _Memory);
    return _Memory._reachr_Mandate_order;
    }
  function Mandate_owner() external view returns (address payable) {
    Memory memory _Memory;
    bool  _ja;
    _reacha_Mandate_owner(_ja, _Memory);
    return _Memory._reachr_Mandate_owner;
    }
  function Owner_approveMerchant(address payable v51302) external payable returns (bool) {
    Memory memory _Memory;
    _reacha_Owner_approveMerchant(v51302, _Memory);
    return _Memory._reachr_Owner_approveMerchant;
    }
  function Owner_removeMerchant(address payable v51308) external payable returns (bool) {
    Memory memory _Memory;
    _reacha_Owner_removeMerchant(v51308, _Memory);
    return _Memory._reachr_Owner_removeMerchant;
    }
  function Owner_unfreeze() external payable returns (bool) {
    Memory memory _Memory;
    bool  _ja;
    _reacha_Owner_unfreeze(_ja, _Memory);
    return _Memory._reachr_Owner_unfreeze;
    }
  constructor(T18 memory v51315) payable {
    current_step = 0x0;
    creation_time = uint256(block.number);
    Memory memory _Memory;
    _reachi_0(v51315, _Memory);
    }
  function _reachp_2(T16 calldata v51318) external payable returns (bool) {
    Memory memory _Memory;
    _reachi_2(v51318, _Memory);
    }
  function _reachm_0Ref(address addr) external view returns (T0 memory res) {
    res = __reachm_0Ref(addr);
    }
  function _reachm_1Ref(bytes32 addr) external view returns (T2 memory res) {
    res = __reachm_1Ref(addr);
    }
  function _reachm_2Ref(bytes32 addr) external view returns (T3 memory res) {
    res = __reachm_2Ref(addr);
    }
  function _reachm_3Ref(uint256 addr) external view returns (T5 memory res) {
    res = __reachm_3Ref(addr);
    }
  }
