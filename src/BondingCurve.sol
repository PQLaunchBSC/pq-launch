// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {TaxToken} from "./TaxToken.sol";

/// @notice Minimal PancakeSwap V2 factory surface used at graduation.
interface IPancakeFactory {
    function getPair(address tokenA, address tokenB) external view returns (address pair);
    function createPair(address tokenA, address tokenB) external returns (address pair);
}

/// @notice Minimal PancakeSwap V2 pair surface used at graduation.
interface IPancakePair {
    function token0() external view returns (address);
    function token1() external view returns (address);
    function totalSupply() external view returns (uint256);
    function mint(address to) external returns (uint256 liquidity);
    function skim(address to) external;
}

/// @notice Minimal WBNB surface: wrap native BNB for the pair.
interface IWBNB {
    function deposit() external payable;
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @title BondingCurve
/// @notice Internal (pre-graduation) market for one TaxToken: Flap-style
/// virtual-reserve constant-product pricing against native BNB, item 1 of
/// the order of attack confirmed by CC on 2026-12-27.
///
/// Lifecycle:
/// 1. The factory deploys this curve, then the TaxToken (which mints the
///    whole supply here), then calls `initialize(token)` once. The two-step
///    wiring is forced by TaxToken requiring a contract curve: during this
///    contract's construction `address(this).code.length` is still 0, so
///    the token cannot be created from here. Trading reverts until
///    initialized, and initialize binds token.curve / token.factory /
///    supply / balance, so a wrong token cannot be wired in.
/// 2. Buys pay BNB and receive tokens minus the token's 1% buy tax; sells
///    return tokens (1% sell tax taken by the token) and receive BNB.
///    Pricing is on the gross token amount leaving the curve on a buy and
///    on the net amount actually arriving on a sell, so the reserve
///    invariant `token.balanceOf(curve) == lpTokenReserve() + reserveToken`
///    holds after every trade: the LP reserve is never sold on the curve.
///    It also holds after `seedPool()` (pass 54): seeding moves the LP
///    reserve into the pair and `lpTokenReserve()` then returns 0, so
///    the curve's remaining balance is exactly the unsold `reserveToken`
///    (previously the getter kept reporting the seeded reserve, and
///    integrators summing it double-counted tokens now in the pool).
/// 3. When real BNB collected reaches `graduationThreshold`, the curve
///    graduates: trading halts permanently. A buy that would overshoot
///    the threshold is partially filled up to the threshold and the
///    excess BNB refunded in the same transaction. Anyone may then call
///    `seedPool()` once: it creates the PancakeSwap V2 pair (token/WBNB),
///    registers it on the token (so the seeding transfer is tax-exempt
///    and later pair trades are taxed), seeds it with all collected BNB
///    (wrapped) plus the LP token reserve, and mints the LP tokens to
///    `lpRecipient` — the factory passes a burn/locker address there, so
///    liquidity is locked by construction; this contract never holds LP.
///    Unsold curve tokens stay locked in this contract forever (there is
///    deliberately no withdrawal path), which also keeps the pool's
///    opening price near the curve's final price when the factory picks
///    parameters accordingly (lpReserve ~= reserveToken * realBnb /
///    (virtualBnb + realBnb) at graduation).
///
/// Accounting notes:
/// - `realBnb` is tracked in state, never read from `address(this).balance`,
///   so BNB forced in (selfdestruct / coinbase) cannot inflate sell
///   payouts or trigger graduation.
/// - Sell payouts are additionally capped by `realBnb`: virtual reserves
///   set the price, they are not money the curve holds.
/// - Economic parameters (virtual BNB reserve, tokens for sale, graduation
///   threshold) are constructor inputs, not presets; CC has fixed only the
///   1% buy / 1% sell tax so far. The factory will supply the chosen values.
contract BondingCurve {
    /// @notice Sanity caps keeping reserve products far from overflow:
    /// reserveToken <= 1e30 and reserveBnb <= ~2e24 wei, so their product
    /// stays under 2^256 by many orders of magnitude.
    uint256 public constant MAX_TOTAL_SUPPLY = 1e30;
    uint256 public constant MAX_BNB_RESERVE = 1_000_000 ether;

    /// @notice Factory that deployed this curve; the only initializer.
    address public immutable factory;
    /// @notice Virtual BNB reserve seeding the initial price.
    uint256 public immutable virtualBnbReserve;
    /// @notice Tokens offered on the curve; the rest of the supply is the
    /// graduation LP reserve and is never sold here.
    uint256 public immutable tokensForSale;
    /// @notice Real BNB collected at which the curve graduates.
    uint256 public immutable graduationThreshold;

    TaxToken public token;
    bool public initialized;
    bool public graduated;
    bool public poolSeeded;
    /// @notice PancakeSwap pair created/verified at graduation.
    address public pair;
    /// @notice Graduation wiring, set once by `initialize`: PancakeSwap
    /// factory, WBNB, and where LP tokens are minted (burn/locker).
    address public pancakeFactory;
    address public wbnb;
    address public lpRecipient;

    /// @notice Virtual BNB reserve + real BNB collected - BNB paid out.
    uint256 public reserveBnb;
    /// @notice Tokens still available on the curve (virtual token reserve).
    uint256 public reserveToken;
    /// @notice Real BNB held for graduation (state-tracked, see header).
    uint256 public realBnb;

    uint256 private _entered;

    event Initialized(address indexed token, uint256 totalSupply, uint256 lpTokenReserve);
    event Buy(
        address indexed buyer, uint256 bnbIn, uint256 grossTokensOut, uint256 netTokensOut, uint256 refund
    );
    event Sell(address indexed seller, uint256 grossTokensIn, uint256 netTokensIn, uint256 bnbOut);
    event Graduated(uint256 realBnb, uint256 reserveToken);
    event PoolSeeded(
        address indexed pair, uint256 bnbSeeded, uint256 tokensSeeded, uint256 liquidity
    );

    error ZeroAddress();
    error NotContract(address account);
    error InvalidParams();
    error NotFactory(address caller);
    error AlreadyInitialized();
    error NotInitialized();
    error TokenMismatch();
    error AlreadyGraduated();
    error ZeroAmount();
    error Slippage(uint256 quoted, uint256 minOut);
    error InsufficientRealBnb(uint256 payout, uint256 realBnb);
    error NotGraduated();
    error PoolAlreadySeeded(address pair);
    error PairAlreadySeeded(address pair);
    error PairMismatch(address pair);
    error BnbTransferFailed(address to, uint256 amount);
    error Reentrant();

    constructor(
        address factory_,
        uint256 virtualBnbReserve_,
        uint256 tokensForSale_,
        uint256 graduationThreshold_
    ) {
        if (factory_ == address(0)) revert ZeroAddress();
        if (factory_.code.length == 0) revert NotContract(factory_);
        if (
            virtualBnbReserve_ == 0 || virtualBnbReserve_ > MAX_BNB_RESERVE || tokensForSale_ == 0
                || graduationThreshold_ == 0 || graduationThreshold_ > MAX_BNB_RESERVE
        ) revert InvalidParams();
        factory = factory_;
        virtualBnbReserve = virtualBnbReserve_;
        tokensForSale = tokensForSale_;
        graduationThreshold = graduationThreshold_;
    }

    /// @notice Wire the TaxToken and graduation config in, exactly once,
    /// factory-only. The token must name this curve and the same factory,
    /// hold its whole supply here, and leave a non-zero LP reserve beyond
    /// `tokensForSale`. `pancakeFactory_`/`wbnb_` must be contracts;
    /// `lpRecipient_` is where LP tokens are minted at graduation (the
    /// factory passes a burn or locker address; an EOA there would leave
    /// liquidity unlocked, so that choice is the factory's responsibility
    /// and is visible on chain from launch).
    function initialize(
        TaxToken token_,
        address pancakeFactory_,
        address wbnb_,
        address lpRecipient_
    ) external {
        if (msg.sender != factory) revert NotFactory(msg.sender);
        if (initialized) revert AlreadyInitialized();
        if (address(token_) == address(0)) revert ZeroAddress();
        if (address(token_).code.length == 0) revert NotContract(address(token_));
        if (pancakeFactory_ == address(0) || wbnb_ == address(0) || lpRecipient_ == address(0)) {
            revert ZeroAddress();
        }
        if (pancakeFactory_.code.length == 0) revert NotContract(pancakeFactory_);
        if (wbnb_.code.length == 0) revert NotContract(wbnb_);
        // LP (and skimmed donations) minted/sent to the curve or the token
        // itself would be stuck there forever — neither has a withdrawal
        // path — so a colliding lpRecipient fails closed at wiring time
        // instead of silently locking graduation liquidity (pass 5).
        if (lpRecipient_ == address(this) || lpRecipient_ == address(token_)) {
            revert InvalidParams();
        }
        uint256 supply = token_.totalSupply();
        if (
            token_.curve() != address(this) || token_.factory() != factory || supply == 0
                || supply > MAX_TOTAL_SUPPLY || tokensForSale >= supply
                || token_.balanceOf(address(this)) != supply
                // Pass 38: a pre-registered pair or pre-enabled pair
                // trading would make seedPool revert forever at
                // graduation, locking the collected BNB. The factory
                // registers the pair only after initialize.
                || token_.pair() != address(0) || token_.pairTradingEnabled()
        ) revert TokenMismatch();

        token = token_;
        pancakeFactory = pancakeFactory_;
        wbnb = wbnb_;
        lpRecipient = lpRecipient_;
        initialized = true;
        reserveBnb = virtualBnbReserve;
        reserveToken = tokensForSale;
        emit Initialized(address(token_), supply, supply - tokensForSale);
    }

    /// @notice Tokens still held back for graduation liquidity: the
    /// supply share never sold on the curve, until `seedPool()` moves
    /// it into the pair — after which this returns 0 (pass 54; the
    /// seeded tokens are the pair's, not a reserve of this curve).
    /// Invariant in both phases (absent direct donations):
    /// token.balanceOf(this) == lpTokenReserve() + reserveToken.
    function lpTokenReserve() public view returns (uint256) {
        if (!initialized || poolSeeded) return 0;
        return token.totalSupply() - tokensForSale;
    }

    /// @notice Quote a buy of `bnbIn` wei. Buys are capped at the BNB still
    /// needed to graduate; the excess is quoted as `refund`. `netOut` is
    /// what the buyer actually receives after the 1% buy tax. The quote
    /// is caller-dependent by design (review pass 2): tax is computed
    /// for `msg.sender` as buyer, exactly as `buy` will apply it, so
    /// integrators must quote from the address that will actually buy
    /// (quoting from the tax recipient / pair / curve address would
    /// show a tax-exempt net that a normal buyer will not get).
    function quoteBuy(uint256 bnbIn)
        public
        view
        returns (uint256 effectiveIn, uint256 grossOut, uint256 netOut, uint256 refund)
    {
        if (!initialized) revert NotInitialized();
        if (graduated) revert AlreadyGraduated();
        uint256 remaining = graduationThreshold - realBnb;
        effectiveIn = bnbIn < remaining ? bnbIn : remaining;
        refund = bnbIn - effectiveIn;
        grossOut = reserveToken * effectiveIn / (reserveBnb + effectiveIn);
        (uint256 tax,) = token.taxFor(address(this), msg.sender, grossOut);
        netOut = grossOut - tax;
    }

    /// @notice Quote selling `grossIn` tokens (the amount the seller sends;
    /// the curve receives it minus the 1% sell tax, and pricing is on that
    /// net amount). Payout is capped by real BNB held. Caller-dependent
    /// like `quoteBuy`: tax is computed for `msg.sender` as seller.
    function quoteSell(uint256 grossIn) public view returns (uint256 netIn, uint256 bnbOut) {
        if (!initialized) revert NotInitialized();
        if (graduated) revert AlreadyGraduated();
        // No seller can hold more than total supply (pass 7): quoting
        // beyond it is meaningless, and an absurd grossIn would
        // otherwise overflow the reserve product below and panic
        // instead of failing cleanly. With this cap, netIn <= 1e30 and
        // reserveBnb <= ~2e24, so the product stays far from overflow.
        if (grossIn > token.totalSupply()) revert InvalidParams();
        (uint256 tax,) = token.taxFor(msg.sender, address(this), grossIn);
        netIn = grossIn - tax;
        bnbOut = reserveBnb * netIn / (reserveToken + netIn);
        if (bnbOut > realBnb) bnbOut = realBnb;
    }

    /// @notice Buy tokens with BNB. `minNetOut` is checked against the
    /// after-tax amount the buyer receives. Excess BNB beyond the
    /// graduation threshold is refunded; reaching the threshold graduates
    /// the curve and halts trading.
    function buy(uint256 minNetOut) external payable returns (uint256 netOut) {
        if (_entered != 0) revert Reentrant();
        _entered = 1;
        if (msg.value == 0) revert ZeroAmount();
        (uint256 effectiveIn, uint256 grossOut, uint256 quotedNet, uint256 refund) =
            quoteBuy(msg.value);
        if (grossOut == 0) revert ZeroAmount();
        if (quotedNet < minNetOut) revert Slippage(quotedNet, minNetOut);
        netOut = quotedNet;

        // Effects before interactions; a failed transfer/refund reverts all.
        reserveBnb += effectiveIn;
        reserveToken -= grossOut;
        realBnb += effectiveIn;
        bool graduatesNow = realBnb >= graduationThreshold;
        if (graduatesNow) graduated = true;

        // Gross amount leaves the curve; TaxToken takes the 1% buy tax.
        if (!token.transfer(msg.sender, grossOut)) revert TokenMismatch();
        if (refund != 0) _sendBnb(msg.sender, refund);

        _entered = 0;
        emit Buy(msg.sender, effectiveIn, grossOut, netOut, refund);
        if (graduatesNow) emit Graduated(realBnb, reserveToken);
    }

    /// @notice Sell `grossIn` tokens back to the curve (requires allowance;
    /// the curve receives grossIn minus the 1% sell tax). `minBnbOut` is
    /// the slippage floor on the BNB payout.
    function sell(uint256 grossIn, uint256 minBnbOut) external returns (uint256 bnbOut) {
        if (_entered != 0) revert Reentrant();
        _entered = 1;
        if (grossIn == 0) revert ZeroAmount();
        (uint256 netIn, uint256 quotedOut) = quoteSell(grossIn);
        if (quotedOut == 0) revert ZeroAmount();
        if (quotedOut < minBnbOut) revert Slippage(quotedOut, minBnbOut);
        if (quotedOut > realBnb) revert InsufficientRealBnb(quotedOut, realBnb);
        bnbOut = quotedOut;

        reserveBnb -= bnbOut;
        reserveToken += netIn;
        realBnb -= bnbOut;

        if (!token.transferFrom(msg.sender, address(this), grossIn)) revert TokenMismatch();
        _sendBnb(msg.sender, bnbOut);

        _entered = 0;
        emit Sell(msg.sender, grossIn, netIn, bnbOut);
    }

    /// @notice Seed the PancakeSwap pool after graduation. Permissionless
    /// and exactly once: creates the token/WBNB pair if needed, registers
    /// it on the token, transfers the LP token reserve (tax-exempt
    /// curve -> pair) and all collected BNB (wrapped to WBNB), then mints
    /// LP tokens straight to `lpRecipient` (burn/locker). Unsold curve
    /// tokens remain locked here; `realBnb` is zeroed so the accounting
    /// can never be spent twice. Any failure reverts the whole call and
    /// it can be retried.
    ///
    /// Griefing surface, closed in two layers: the factory pre-creates
    /// the pair at launch, and TaxToken locks all pair transfers until
    /// this call enables trading after the LP mint, so holders who
    /// bought on the curve cannot pre-seed the pair in between. The
    /// PairAlreadySeeded check remains as a backstop (e.g. a standalone
    /// curve whose pair was seeded through some other token path): it
    /// reverts rather than donating graduation funds into a skewed pool.
    ///
    /// Donation surface (security review pass 3): the pair lock stops
    /// TaxToken donations, but nothing can stop WBNB donations to the
    /// pre-created pair. Unsynced excess would be counted by `mint` and
    /// skew the opening price, so excess balances are skimmed to
    /// `lpRecipient` (the burn/locker) before seeding — the donor's
    /// funds are burned/locked, the pool opens at exactly the intended
    /// reserves, and a dust donation cannot brick graduation the way a
    /// revert-on-nonzero-balance check would. Residual: a donation
    /// followed by `sync()` is already in reserves and cannot be skimmed;
    /// it skews the opening price upward at the donor's own expense
    /// (the extra WBNB stays in the pool behind burned LP) and cannot
    /// brick or drain seeding, so it is accepted rather than reverted on.
    function seedPool() external returns (address pair_, uint256 liquidity) {
        if (_entered != 0) revert Reentrant();
        _entered = 1;
        if (!initialized) revert NotInitialized();
        if (!graduated) revert NotGraduated();
        if (poolSeeded) revert PoolAlreadySeeded(pair);

        uint256 bnbToSeed = realBnb;
        uint256 tokensToSeed = lpTokenReserve();
        if (bnbToSeed == 0 || tokensToSeed == 0) revert ZeroAmount();

        pair_ = IPancakeFactory(pancakeFactory).getPair(address(token), wbnb);
        if (pair_ == address(0)) {
            pair_ = IPancakeFactory(pancakeFactory).createPair(address(token), wbnb);
        }
        if (pair_.code.length == 0) revert PairMismatch(pair_);
        address token0 = IPancakePair(pair_).token0();
        address token1 = IPancakePair(pair_).token1();
        bool ordered = (token0 == address(token) && token1 == wbnb)
            || (token0 == wbnb && token1 == address(token));
        if (!ordered) revert PairMismatch(pair_);
        if (IPancakePair(pair_).totalSupply() != 0) revert PairAlreadySeeded(pair_);
        // LP minted to the pair itself would sit in the pair as excess
        // balance anyone could `burn` against to drain the pool, so a
        // misconfigured lpRecipient fails closed here (funds stay in the
        // curve) instead of seeding a drainable pool. Deployment config
        // must still pick a real burn/locker address.
        if (lpRecipient == pair_) revert PairMismatch(pair_);

        // Effects before interactions; a revert below rolls everything back.
        poolSeeded = true;
        pair = pair_;
        realBnb = 0;

        // Remove any donated excess balances before seeding (see header).
        // Before pair registration on purpose: in the standalone-curve
        // path the pair is not registered yet, so a donated TaxToken
        // excess can still leave the pair; in the factory path the pair
        // is registered and its TaxToken balance is guaranteed zero by
        // the pair lock, so only WBNB excess moves (the pair's skim
        // still calls transfer(0) on the TaxToken side — exempt from
        // the lock since pass 53).
        IPancakePair(pair_).skim(lpRecipient);

        // Register first so the seeding transfer is tax-exempt and pair
        // trades are taxed from the first swap. If the factory already
        // registered this same pair at launch, setPair would revert, so
        // only call it when unset — and refuse a different registered pair.
        address registered = token.pair();
        if (registered == address(0)) {
            token.setPair(pair_);
        } else if (registered != pair_) {
            revert PairMismatch(registered);
        }

        if (!token.transfer(pair_, tokensToSeed)) revert TokenMismatch();
        IWBNB(wbnb).deposit{value: bnbToSeed}();
        if (!IWBNB(wbnb).transfer(pair_, bnbToSeed)) revert TokenMismatch();
        liquidity = IPancakePair(pair_).mint(lpRecipient);
        if (liquidity == 0) revert ZeroAmount();
        // Last step: unlock pair transfers on the token. Until here the
        // token reverted every pair transfer except the seeding one
        // above, so no holder could pre-seed the pair and brick this
        // call (see TaxToken header).
        token.enablePairTrading();

        _entered = 0;
        emit PoolSeeded(pair_, bnbToSeed, tokensToSeed, liquidity);
    }

    function _sendBnb(address to, uint256 amount) private {
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert BnbTransferFailed(to, amount);
    }
}
