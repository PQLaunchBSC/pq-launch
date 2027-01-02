// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @title TaxToken
/// @notice Flap-style tax token template for the pq-bsc launchpad (item 1
/// of the order of attack confirmed by CC on 2026-12-27).
///
/// Rules, all fixed at construction — there is no owner, and nobody can
/// mint, pause, blacklist, or change the tax after launch:
/// - Fixed supply, minted once in the constructor to the bonding-curve
///   contract (`curve`), which sells it on the internal curve and later
///   seeds the PancakeSwap pool at graduation.
/// - Buy tax 1% / sell tax 1% (CC's initial rates), taken in token and
///   sent immediately to `taxRecipient` (a distribution contract can be
///   the recipient later; the split rule is a separate step). A "buy" is
///   a transfer out of the curve or the AMM pair to a user; a "sell" is
///   a transfer from a user into the curve or the pair. Plain
///   wallet-to-wallet transfers are untaxed.
/// - Graduation liquidity seeding (curve -> pair) is exempt, so the pool
///   receives exactly the amount the curve intends to seed; the tax
///   recipient's own transfers are exempt so collected tax is not taxed
///   again on its way out.
/// - The AMM pair is registered exactly once via `setPair`, by `factory`
///   (at launch, pre-created) or by `curve` itself during graduation.
///   Registration alone does NOT open pair trading: every transfer to or
///   from the pair reverts until `enablePairTrading` (curve-only,
///   called by the curve at the end of graduation seeding), except the
///   curve -> pair seeding transfer itself. This lock is load-bearing:
///   the pair exists from launch while holders already hold tokens from
///   curve buys, so without it anyone could donate tokens + WBNB to the
///   pair and mint LP before graduation; `seedPool` would then revert
///   forever on the non-empty pair and the collected graduation BNB
///   would be trapped in the curve with no withdrawal path.
///
/// PancakeSwap note: after graduation this is a fee-on-transfer token;
/// routers must use the *SupportingFeeOnTransferTokens swap variants.
contract TaxToken {
    string public name;
    string public symbol;
    uint8 public constant decimals = 18;
    uint256 public totalSupply;

    /// @notice Buy/sell tax in basis points: 100 = 1% each (CC, 2026-12-27).
    uint256 public constant BUY_TAX_BPS = 100;
    uint256 public constant SELL_TAX_BPS = 100;
    uint256 private constant BPS_DENOMINATOR = 10_000;

    /// @notice Bonding-curve contract holding the whole supply at launch.
    address public immutable curve;
    /// @notice May register the AMM pair (once); the curve may too, at graduation.
    address public immutable factory;
    /// @notice Receives all collected tax, in token, per trade.
    address public immutable taxRecipient;
    /// @notice Token creator (recorded for indexers / tax distribution).
    address public immutable creator;
    /// @notice PancakeSwap pair, registered once (at launch or graduation).
    address public pair;
    /// @notice False until graduation seeding completes; pair transfers
    /// revert while false (except curve -> pair seeding). See header.
    bool public pairTradingEnabled;

    mapping(address account => uint256 balance) public balanceOf;
    mapping(address owner => mapping(address spender => uint256 amount)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event TaxCollected(address indexed trader, bool isBuy, uint256 taxAmount);
    event PairSet(address indexed pair);
    event PairTradingEnabled(address indexed pair);

    error ZeroAddress();
    error NotContract(address account);
    error InvalidParams();
    error NotFactory(address caller);
    error NotCurve(address caller);
    error PairAlreadySet(address pair);
    error PairNotSet();
    error PairTradingAlreadyEnabled();
    error PairTradingLocked(address pair);
    error InsufficientBalance(address from, uint256 balance, uint256 needed);
    error InsufficientAllowance(address spender, uint256 allowance, uint256 needed);

    constructor(
        string memory name_,
        string memory symbol_,
        uint256 totalSupply_,
        address creator_,
        address curve_,
        address factory_,
        address taxRecipient_
    ) {
        if (bytes(name_).length == 0 || bytes(symbol_).length == 0 || totalSupply_ == 0) {
            revert InvalidParams();
        }
        if (
            creator_ == address(0) || curve_ == address(0) || factory_ == address(0)
                || taxRecipient_ == address(0)
        ) revert ZeroAddress();
        // Curve/factory must be contracts: an EOA curve could dump the
        // whole supply untaxed, and an EOA factory could register a fake
        // pair to tax (or dodge tax on) arbitrary transfers.
        if (curve_.code.length == 0) revert NotContract(curve_);
        if (factory_.code.length == 0) revert NotContract(factory_);
        // Identity collisions corrupt tax classification (review pass 5):
        // taxRecipient == curve/factory would make every trade tax-exempt
        // via the recipient exemption (and pile collected tax back into
        // the curve, breaking its reserve invariant); curve == factory
        // would let the supply holder also register/enable the pair.
        if (curve_ == factory_ || taxRecipient_ == curve_ || taxRecipient_ == factory_) {
            revert InvalidParams();
        }

        name = name_;
        symbol = symbol_;
        totalSupply = totalSupply_;
        creator = creator_;
        curve = curve_;
        factory = factory_;
        taxRecipient = taxRecipient_;

        balanceOf[curve_] = totalSupply_;
        emit Transfer(address(0), curve_, totalSupply_);
    }

    /// @notice Register the PancakeSwap pair at graduation. Factory- or
    /// curve-only, exactly once, and the pair must be a contract.
    /// Irreversible: a wrong pair cannot be swapped for another, so the
    /// caller must create/verify the real pair before calling this.
    function setPair(address pair_) external {
        if (msg.sender != factory && msg.sender != curve) revert NotFactory(msg.sender);
        if (pair != address(0)) revert PairAlreadySet(pair);
        if (pair_ == address(0)) revert ZeroAddress();
        // The pair must be a distinct market contract, never the curve,
        // the token itself, the factory, or the tax recipient (any of
        // those would corrupt buy/sell classification; pair ==
        // taxRecipient would additionally exempt every pair trade).
        if (pair_ == curve || pair_ == address(this) || pair_ == factory || pair_ == taxRecipient) {
            revert InvalidParams();
        }
        if (pair_.code.length == 0) revert NotContract(pair_);
        pair = pair_;
        emit PairSet(pair_);
    }

    /// @notice Open pair trading after graduation seeding. Curve-only
    /// (pass 59: the factory seat was removed — the factory never
    /// calls this in the launch flow, and a second seat that could
    /// open the pair before graduation seeding would defeat the
    /// pre-graduation pair lock if the factory were ever tricked or
    /// upgraded into calling it), exactly once, pair must be
    /// registered. The curve calls this as the last step of
    /// `seedPool`, after the LP mint, so the pair can never receive
    /// user tokens before its graduation liquidity.
    function enablePairTrading() external {
        if (msg.sender != curve) revert NotCurve(msg.sender);
        if (pair == address(0)) revert PairNotSet();
        if (pairTradingEnabled) revert PairTradingAlreadyEnabled();
        pairTradingEnabled = true;
        emit PairTradingEnabled(pair);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        if (spender == address(0)) revert ZeroAddress();
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _transfer(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) {
            if (allowed < amount) revert InsufficientAllowance(msg.sender, allowed, amount);
            // Allowance is spent on the gross amount; the recipient gets
            // amount minus any sell/buy tax (standard fee-on-transfer).
            allowance[from][msg.sender] = allowed - amount;
        }
        _transfer(from, to, amount);
        return true;
    }

    /// @notice Tax that a transfer of `amount` from `from` to `to` would
    /// pay right now, and whether it counts as a buy. Exposed so the
    /// curve, frontend, and indexers quote the exact same numbers the
    /// transfer will apply (floor rounding: amounts under 100 wei of
    /// token pay 0 tax).
    function taxFor(address from, address to, uint256 amount)
        public
        view
        returns (uint256 tax, bool isBuy)
    {
        // Exemptions first: graduation seeding and the tax recipient's
        // own movements never pay tax.
        if (from == taxRecipient || to == taxRecipient) return (0, false);
        if (from == curve && to == pair && pair != address(0)) return (0, false);

        bool fromMarket = from == curve || (pair != address(0) && from == pair);
        bool toMarket = to == curve || (pair != address(0) && to == pair);
        if (fromMarket && !toMarket) {
            return (_bps(amount, BUY_TAX_BPS), true);
        }
        if (toMarket && !fromMarket) {
            return (_bps(amount, SELL_TAX_BPS), false);
        }
        // Wallet-to-wallet, or market-to-market (curve <-> pair outside
        // the exempt seeding direction): untaxed.
        return (0, false);
    }

    /// @dev floor(amount * bps / 10_000) without overflow for any amount.
    function _bps(uint256 amount, uint256 bps) private pure returns (uint256) {
        return amount / BPS_DENOMINATOR * bps
            + amount % BPS_DENOMINATOR * bps / BPS_DENOMINATOR;
    }

    function _transfer(address from, address to, uint256 amount) private {
        if (to == address(0)) revert ZeroAddress();
        // Pre-graduation pair lock (see header): only the curve's seeding
        // transfer may touch the pair until trading is enabled. This also
        // covers tax-recipient payouts aimed at the pair. Zero-amount
        // transfers are exempt (pass 53): they move nothing, and the
        // real PancakePair.skim() unconditionally transfers both tokens
        // during seedPool — with the pair pre-registered at launch and
        // its TaxToken balance zero, the zero leg hit this lock and
        // bricked graduation seeding (16 BNB trapped) against the real
        // pair while conditional test mocks hid it.
        if (
            amount != 0 && pair != address(0) && !pairTradingEnabled
                && (from == pair || to == pair) && !(from == curve && to == pair)
        ) revert PairTradingLocked(pair);
        uint256 fromBalance = balanceOf[from];
        if (fromBalance < amount) revert InsufficientBalance(from, fromBalance, amount);

        (uint256 tax, bool isBuy) = taxFor(from, to, amount);
        uint256 received = amount - tax;

        unchecked {
            balanceOf[from] = fromBalance - amount;
            balanceOf[to] += received;
            if (tax != 0) balanceOf[taxRecipient] += tax;
        }
        emit Transfer(from, to, received);
        if (tax != 0) {
            emit Transfer(from, taxRecipient, tax);
            emit TaxCollected(isBuy ? to : from, isBuy, tax);
        }
    }
}
