// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {LaunchPermit} from "./LaunchPermit.sol";
import {ITokenFactory} from "./Launchpad.sol";
import {TaxToken} from "./TaxToken.sol";
import {BondingCurve, IPancakeFactory, IPancakePair} from "./BondingCurve.sol";
import {TaxDistributor, ITaxTokenView, ITaxDistributorDeployer} from "./TaxDistributor.sol";

/// @title TokenFactory
/// @notice Real `ITokenFactory` behind the Launchpad (final piece of item 1
/// of the order of attack confirmed by CC on 2026-12-27): one `createToken`
/// call deploys and wires the whole Flap-style launch — TaxDistributor
/// (creator/platform tax split), BondingCurve (internal market), TaxToken
/// (1% buy / 1% sell tax, whole supply minted to the curve) — and
/// pre-creates the PancakeSwap token/WBNB pair, registering it on the token
/// immediately.
///
/// Why pre-create the pair at launch: it closes the graduation griefing
/// surface noted in BondingCurve. If the pair only came into existence at
/// graduation, anyone could create it first and seed dust liquidity,
/// forcing `seedPool` to revert with PairAlreadySeeded. Pre-creation alone
/// is not enough, though: curve buyers hold tokens long before graduation
/// and could donate them (plus WBNB) into the pre-created pair and mint
/// LP, bricking `seedPool` just the same. So TaxToken additionally locks
/// every pair transfer from registration until the curve enables pair
/// trading at the end of graduation seeding (the curve -> pair seeding
/// transfer itself is exempt and untaxed). Together the pair is
/// guaranteed empty until seeding, and `seedPool` reuses this exact pair.
///
/// Access control: only the Launchpad may call `createToken`, so nobody can
/// mint a launchpad token without an ML-DSA-65 permit. The Launchpad needs
/// this factory's address at its own construction, so the wiring is
/// two-step: deploy factory, deploy Launchpad(permit, factory), then the
/// deployer calls `setLaunchpad` once (contract-only, irreversible, same
/// pattern as LaunchPermit.setConsumer). Until then `createToken` always
/// reverts — the safe default.
///
/// Economics are constructor inputs. CC has fixed the 1% / 1% tax rates
/// and, on 2026-12-27, the tax split: 70% to the token creator, 30% to the
/// platform (`DEFAULT_CREATOR_SHARE_BPS`, the value deployment config
/// passes as `creatorShareBps_`). The virtual BNB reserve, graduation
/// threshold, share of supply sold on the curve (`tokensForSaleBps`, the
/// remainder is the graduation LP reserve), platform address, and LP
/// recipient (burn/locker) are supplied at deployment and immutable
/// afterwards; changing them means deploying a new factory + Launchpad.
/// Per-launch values (name/symbol/supply/creator) come from the signed
/// permit params and are passed through unchanged.
/// @notice The slice of Launchpad setLaunchpad cross-checks (pass 38).
interface ILaunchpadFactoryView {
    function factory() external view returns (address);
}

contract TokenFactory is ITokenFactory {
    uint256 private constant BPS_DENOMINATOR = 10_000;

    /// @notice Default creator share of collected tax: 70% creator /
    /// 30% platform (decided by CC on 2026-12-27). Deployment config
    /// passes this as `creatorShareBps_`.
    uint256 public constant DEFAULT_CREATOR_SHARE_BPS = 7_000;

    /// @notice Deployer; the only account that may wire the Launchpad, once.
    address public immutable deployer;
    /// @notice Platform side of the tax split for every launched token.
    address public immutable platform;
    /// @notice Creator share of collected tax, in bps (0..10_000).
    uint256 public immutable creatorShareBps;
    /// @notice Virtual BNB reserve seeding each curve's initial price.
    uint256 public immutable virtualBnbReserve;
    /// @notice Real BNB collected at which each curve graduates.
    uint256 public immutable graduationThreshold;
    /// @notice Share of each token's supply sold on the curve, in bps
    /// (1..9_999); the remainder is the graduation LP reserve.
    uint256 public immutable tokensForSaleBps;
    /// @notice PancakeSwap V2 factory used to pre-create pairs.
    address public immutable pancakeFactory;
    /// @notice WBNB paired against every launched token.
    address public immutable wbnb;
    /// @notice Where LP tokens are minted at graduation (burn/locker).
    address public immutable lpRecipient;
    /// @notice RevenueTakeover singleton authorized to redirect each
    /// token's creator tax share after a passed holder vote.
    address public immutable takeover;
    /// @notice Deploys each token's TaxDistributor (see header: keeps
    /// distributor creation code out of this factory's bytecode).
    address public immutable distributorDeployer;

    /// @notice The only caller allowed to create tokens; set once.
    address public launchpad;
    /// @notice Number of tokens created through this factory.
    uint256 public tokenCount;
    /// @notice token -> its bonding curve / tax distributor / pair, for
    /// frontend and indexers. Zero for tokens not created here.
    mapping(address token => address curve) public curveOf;
    mapping(address token => address distributor) public distributorOf;
    mapping(address token => address pair) public pairOf;

    event LaunchpadSet(address indexed launchpad);
    event TokenCreated(
        address indexed token,
        address indexed creator,
        address curve,
        address distributor,
        address pair,
        uint256 totalSupply,
        uint256 tokensForSale
    );

    error ZeroAddress();
    error NotContract(address account);
    error InvalidParams();
    error NotDeployer(address caller);
    error LaunchpadAlreadySet(address launchpad);
    error WiringMismatch(address account);
    error NotLaunchpad(address caller);
    error PairMismatch(address pair);
    error PairAlreadySeeded(address pair);

    constructor(
        address platform_,
        uint256 creatorShareBps_,
        uint256 virtualBnbReserve_,
        uint256 graduationThreshold_,
        uint256 tokensForSaleBps_,
        address pancakeFactory_,
        address wbnb_,
        address lpRecipient_,
        address takeover_,
        address distributorDeployer_
    ) {
        if (
            platform_ == address(0) || pancakeFactory_ == address(0) || wbnb_ == address(0)
                || lpRecipient_ == address(0) || takeover_ == address(0) || distributorDeployer_ == address(0)
        ) revert ZeroAddress();
        if (pancakeFactory_.code.length == 0) revert NotContract(pancakeFactory_);
        if (wbnb_.code.length == 0) revert NotContract(wbnb_);
        if (takeover_.code.length == 0) revert NotContract(takeover_);
        if (distributorDeployer_.code.length == 0) revert NotContract(distributorDeployer_);
        // Identity collisions (security review pass 6): platform / LP
        // recipient must not be any system contract or each other. The
        // split and LP destination are immutable, so a fat-fingered
        // deployment address would otherwise trap or burn the platform
        // 30% on every token, or hand out withdrawable LP instead of
        // burning it. Fail closed at deployment.
        if (
            platform_ == takeover_ || platform_ == pancakeFactory_ || platform_ == wbnb_
                || platform_ == distributorDeployer_ || platform_ == address(this) || platform_ == lpRecipient_
                || lpRecipient_ == takeover_ || lpRecipient_ == pancakeFactory_ || lpRecipient_ == wbnb_
                || lpRecipient_ == distributorDeployer_ || lpRecipient_ == address(this)
        ) revert InvalidParams();
        // Mirror BondingCurve's caps so a misconfigured factory fails at
        // deployment, not at the first launch.
        if (
            creatorShareBps_ > BPS_DENOMINATOR || tokensForSaleBps_ == 0 || tokensForSaleBps_ >= BPS_DENOMINATOR
                || virtualBnbReserve_ == 0 || virtualBnbReserve_ > 1_000_000 ether || graduationThreshold_ == 0
                || graduationThreshold_ > 1_000_000 ether
        ) revert InvalidParams();
        deployer = msg.sender;
        platform = platform_;
        creatorShareBps = creatorShareBps_;
        virtualBnbReserve = virtualBnbReserve_;
        graduationThreshold = graduationThreshold_;
        tokensForSaleBps = tokensForSaleBps_;
        pancakeFactory = pancakeFactory_;
        wbnb = wbnb_;
        lpRecipient = lpRecipient_;
        takeover = takeover_;
        distributorDeployer = distributorDeployer_;
    }

    /// @notice Wire the Launchpad, exactly once, deployer-only. The
    /// launchpad can trigger token creation (gated by ML-DSA-65 permits on
    /// its side), so it must be a contract, never an EOA.
    function setLaunchpad(address launchpad_) external {
        if (msg.sender != deployer) revert NotDeployer(msg.sender);
        if (launchpad != address(0)) revert LaunchpadAlreadySet(launchpad);
        if (launchpad_ == address(0)) revert ZeroAddress();
        if (launchpad_.code.length == 0) revert NotContract(launchpad_);
        // Cross-check (pass 38): wiring is irreversible and the wired
        // address gains permit-free createToken access, so it must be
        // a Launchpad that names THIS factory — not a stale deployment
        // or an arbitrary contract. No getter = fail closed.
        try ILaunchpadFactoryView(launchpad_).factory() returns (address bound) {
            if (bound != address(this)) revert WiringMismatch(launchpad_);
        } catch {
            revert WiringMismatch(launchpad_);
        }
        launchpad = launchpad_;
        emit LaunchpadSet(launchpad_);
    }

    /// @notice Deploy and wire distributor + curve + token + pair for one
    /// permitted launch. Launchpad-only. Any failure reverts the whole
    /// launch transaction, so the permit nonce is restored and the launch
    /// can be retried; no half-wired token can survive.
    function createToken(LaunchPermit.LaunchParams calldata params) external returns (address token) {
        if (msg.sender != launchpad) revert NotLaunchpad(msg.sender);
        if (
            bytes(params.name).length == 0 || bytes(params.name).length > 256
                || bytes(params.symbol).length == 0 || bytes(params.symbol).length > 64
                || params.totalSupply < 2 || params.totalSupply > 1e30 || params.creator == address(0)
        ) revert InvalidParams();
        // Floor share sold on the curve; the rest is the LP reserve. Both
        // sides must be non-zero (BondingCurve.initialize also enforces
        // tokensForSale < supply), which rules out dust supplies where the
        // bps share rounds to nothing.
        uint256 tokensForSale = params.totalSupply / BPS_DENOMINATOR * tokensForSaleBps + params.totalSupply
            % BPS_DENOMINATOR * tokensForSaleBps / BPS_DENOMINATOR;
        // >= 2 for sale (pass 38): with 1 token on the curve every buy
        // rounds to zero output and the curve can never graduate — a
        // permit burned on a dead token.
        if (tokensForSale < 2 || tokensForSale >= params.totalSupply) revert InvalidParams();

        TaxDistributor distributor = ITaxDistributorDeployer(distributorDeployer)
            .deploy(address(this), params.creator, platform, creatorShareBps, takeover);
        // Verify the externally deployed distributor's config (pass 38):
        // a buggy/swapped deployer returning a wrong split, platform, or
        // takeover would otherwise be wired silently and misdirect tax
        // for the token's whole life. Getters reverting = fail closed.
        if (
            distributor.factory() != address(this) || distributor.creator() != params.creator
                || distributor.platform() != platform || distributor.creatorShareBps() != creatorShareBps
                || distributor.takeover() != takeover || distributor.creatorBeneficiary() != params.creator
        ) revert InvalidParams();
        BondingCurve curve = new BondingCurve(address(this), virtualBnbReserve, tokensForSale, graduationThreshold);
        TaxToken taxToken = new TaxToken(
            params.name,
            params.symbol,
            params.totalSupply,
            params.creator,
            address(curve),
            address(this),
            address(distributor)
        );
        distributor.initialize(ITaxTokenView(address(taxToken)));
        curve.initialize(taxToken, pancakeFactory, wbnb, lpRecipient);

        // Pre-create + register the pair now (see header). Registration
        // locks pair transfers on the token until graduation seeding, so
        // curve buyers cannot pre-seed it. An existing pair here can only
        // be an empty shell someone created for the predicted address;
        // reuse it if truly empty, refuse anything seeded.
        address pair = IPancakeFactory(pancakeFactory).getPair(address(taxToken), wbnb);
        if (pair == address(0)) {
            pair = IPancakeFactory(pancakeFactory).createPair(address(taxToken), wbnb);
        }
        if (pair.code.length == 0) revert PairMismatch(pair);
        address token0 = IPancakePair(pair).token0();
        address token1 = IPancakePair(pair).token1();
        bool ordered =
            (token0 == address(taxToken) && token1 == wbnb) || (token0 == wbnb && token1 == address(taxToken));
        if (!ordered) revert PairMismatch(pair);
        if (IPancakePair(pair).totalSupply() != 0) revert PairAlreadySeeded(pair);
        // Per-launch identity collisions (pass 38): the constructor can
        // only check config against pre-existing system contracts, not
        // against this launch's distributor/curve/token/pair. Platform
        // or LP recipient equal to the pair would trap graduation BNB
        // or leak the platform share as skimmable excess; creator equal
        // to any of them traps the creator share the same way. Revert
        // now, while the permit nonce still restores.
        if (
            platform == address(distributor) || platform == address(curve) || platform == address(taxToken)
                || platform == pair || lpRecipient == address(distributor) || lpRecipient == address(curve)
                || lpRecipient == address(taxToken) || lpRecipient == pair
                || params.creator == address(distributor) || params.creator == address(curve)
                || params.creator == address(taxToken) || params.creator == pair
        ) revert InvalidParams();
        taxToken.setPair(pair);

        token = address(taxToken);
        curveOf[token] = address(curve);
        distributorOf[token] = address(distributor);
        pairOf[token] = pair;
        tokenCount += 1;
        emit TokenCreated(
            token, params.creator, address(curve), address(distributor), pair, params.totalSupply, tokensForSale
        );
    }
}
