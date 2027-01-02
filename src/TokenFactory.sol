// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {LaunchPermit} from "./LaunchPermit.sol";
import {ITokenFactory} from "./Launchpad.sol";
import {TaxToken} from "./TaxToken.sol";
import {BondingCurve, IPancakeFactory, IPancakePair} from "./BondingCurve.sol";
import {TaxDistributor, ITaxTokenView, ITaxDistributorDeployer} from "./TaxDistributor.sol";
import {ILaunchDeployer} from "./LaunchDeployer.sol";
import {VerifierKernels} from "./VerifierKernels.sol";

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
/// @notice The slice of Launchpad setLaunchpad cross-checks (pass 38;
/// permitContract added pass 50 for the platform/LP collision check).
interface ILaunchpadFactoryView {
    function factory() external view returns (address);
    function permitContract() external view returns (address);
}

/// @notice The slice of LaunchPermit setLaunchpad cross-checks (pass 50).
interface IPermitVerifierView {
    function verifier() external view returns (address);
}

/// @notice Route-B verifier's F1600 helper, probed in setLaunchpad:
/// the precompile adapter has no such getter, so the probe is
/// optional — a revert (or a zero answer) means "no helper and no
/// kernels to blacklist".
interface IVerifierHelperView {
    function f1600Helper() external view returns (address);
}

contract TokenFactory is ITokenFactory {
    uint256 private constant BPS_DENOMINATOR = 10_000;

    /// @notice Default creator share of collected tax: 70% creator /
    /// 30% platform (decided by CC on 2026-12-27). Deployment config
    /// passes this as `creatorShareBps_`.
    uint256 public constant DEFAULT_CREATOR_SHARE_BPS = 7_000;

    /// @notice Smallest launchable total supply (pass 54), mirroring
    /// Launchpad.MIN_TOTAL_SUPPLY. Below it a curve's buy quotes can
    /// floor to zero before the graduation threshold is reached
    /// (dust supply 3 = 2 token-wei for sale at 8500 bps), trapping
    /// buyer BNB in a curve that can never graduate or seed its
    /// pool. Enforced here too so a direct createToken caller (or a
    /// future Launchpad without the check) cannot bypass it.
    uint256 public constant MIN_TOTAL_SUPPLY = 1e21;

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
    /// @notice Deploys each launch's BondingCurve + TaxToken (pass 51:
    /// curve/token creation code in this factory pushed its runtime
    /// over EIP-170, making the stack undeployable).
    address public immutable launchDeployer;

    /// @notice The only caller allowed to create tokens; set once.
    address public launchpad;
    /// @notice Permit contract resolved from the launchpad in
    /// setLaunchpad and cached there (pass 59), so createToken can
    /// blacklist it as a creator without re-probing the wiring on
    /// every launch. Zero until setLaunchpad; set once with it.
    address public permitContract;
    /// @notice Signature verifier resolved from the permit contract
    /// in setLaunchpad and cached there (pass 59), same purpose as
    /// permitContract. Zero until setLaunchpad; set once with it.
    address public verifier;
    /// @notice Route-B verifier's F1600 helper, resolved and cached
    /// in setLaunchpad (pass 59). Zero until setLaunchpad, and stays
    /// zero for a verifier with no helper (precompile adapter): in
    /// that case no helper/kernel creator blacklist applies.
    address public f1600Helper;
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
        address distributorDeployer_,
        address launchDeployer_
    ) {
        if (
            platform_ == address(0) || pancakeFactory_ == address(0) || wbnb_ == address(0)
                || lpRecipient_ == address(0) || takeover_ == address(0) || distributorDeployer_ == address(0)
                || launchDeployer_ == address(0)
        ) revert ZeroAddress();
        if (pancakeFactory_.code.length == 0) revert NotContract(pancakeFactory_);
        if (wbnb_.code.length == 0) revert NotContract(wbnb_);
        if (takeover_.code.length == 0) revert NotContract(takeover_);
        if (distributorDeployer_.code.length == 0) revert NotContract(distributorDeployer_);
        if (launchDeployer_.code.length == 0) revert NotContract(launchDeployer_);
        // Identity collisions (security review pass 6): platform / LP
        // recipient must not be any system contract or each other. The
        // split and LP destination are immutable, so a fat-fingered
        // deployment address would otherwise trap or burn the platform
        // 30% on every token, or hand out withdrawable LP instead of
        // burning it. Fail closed at deployment.
        if (
            platform_ == takeover_ || platform_ == pancakeFactory_ || platform_ == wbnb_
                || platform_ == distributorDeployer_ || platform_ == launchDeployer_
                || platform_ == address(this) || platform_ == lpRecipient_
                || lpRecipient_ == takeover_ || lpRecipient_ == pancakeFactory_ || lpRecipient_ == wbnb_
                || lpRecipient_ == distributorDeployer_ || lpRecipient_ == launchDeployer_
                || lpRecipient_ == address(this)
                // Chain system contracts / precompiles (pass 53):
                // platform == 0x1000 trapped the 30% from day one;
                // only the frontend and deploy script checked.
                || _isChainSystemAddress(platform_) || _isChainSystemAddress(lpRecipient_)
                // Mutual distinctness among the system contracts
                // themselves (pass 54): the checks above only kept
                // platform / LP recipient off them. A collision inside
                // the set wires one role's address into another —
                // e.g. takeover == distributorDeployer lets the
                // deployer contract answer takeover calls, wbnb ==
                // pancakeFactory makes every pair lookup hit the
                // token contract — and all of it is immutable, so
                // every launch would inherit the miswiring. None may
                // be this factory either (createToken would call
                // getPair / deploy on itself).
                || pancakeFactory_ == wbnb_ || pancakeFactory_ == takeover_
                || pancakeFactory_ == distributorDeployer_ || pancakeFactory_ == launchDeployer_
                || wbnb_ == takeover_ || wbnb_ == distributorDeployer_ || wbnb_ == launchDeployer_
                || takeover_ == distributorDeployer_ || takeover_ == launchDeployer_
                || distributorDeployer_ == launchDeployer_ || pancakeFactory_ == address(this)
                || wbnb_ == address(this) || takeover_ == address(this)
                || distributorDeployer_ == address(this) || launchDeployer_ == address(this)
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
        launchDeployer = launchDeployer_;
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
        // Identity collisions the constructor cannot see (pass 50): the
        // Launchpad does not exist when the factory is deployed, and the
        // permit/verifier are not constructor inputs, so platform / LP
        // recipient could be wired to one of those system contracts.
        // Launches would then succeed while the platform 30% (or the
        // LP) silently trapped in a contract with no withdrawal path.
        // This is the first point where all three addresses are known;
        // missing getters fail closed like the cross-check above.
        address permit_;
        address verifier_;
        try ILaunchpadFactoryView(launchpad_).permitContract() returns (address boundPermit) {
            permit_ = boundPermit;
        } catch {
            revert WiringMismatch(launchpad_);
        }
        try IPermitVerifierView(permit_).verifier() returns (address boundVerifier) {
            verifier_ = boundVerifier;
        } catch {
            revert WiringMismatch(launchpad_);
        }
        // The verifier's F1600 helper and its two arithmetic kernels
        // (matrix65/forward65, private immutables with no getters —
        // derived from the verifier's CREATE nonces 1 and 2, see
        // VerifierKernels) have no token rescue path either, so
        // platform / LP recipient equal to any of them traps the
        // platform 30% / graduation LP forever. Previously only the
        // deploy script checked the helper and nothing checked the
        // kernels; a factory wired outside that script (or mode b,
        // where setLaunchpad is the operator's later step) slipped
        // through. The kernel check applies only when the helper
        // probe answered, which is what identifies a route-B
        // verifier; the precompile adapter creates no kernels.
        address helper_;
        try IVerifierHelperView(verifier_).f1600Helper() returns (address boundHelper) {
            helper_ = boundHelper;
        } catch {
            helper_ = address(0);
        }
        if (
            platform == launchpad_ || platform == permit_ || platform == verifier_
                || lpRecipient == launchpad_ || lpRecipient == permit_ || lpRecipient == verifier_
                || (helper_ != address(0)
                    && (platform == helper_ || lpRecipient == helper_
                        || VerifierKernels.isKernel(verifier_, platform)
                        || VerifierKernels.isKernel(verifier_, lpRecipient)))
        ) revert InvalidParams();
        launchpad = launchpad_;
        // Cache the resolved permit/verifier/helper for createToken's
        // creator blacklist (pass 59): all three are immutable
        // wiring (launchpad's permit, permit's verifier, route-B
        // verifier's helper), so resolving them once here cannot
        // drift from what a per-launch probe would answer.
        permitContract = permit_;
        verifier = verifier_;
        f1600Helper = helper_;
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
                || params.totalSupply < MIN_TOTAL_SUPPLY || params.totalSupply > 1e30
                || params.creator == address(0)
        ) revert InvalidParams();
        // Creator equal to a known system contract traps the creator
        // 70% forever: none of these has a token rescue path. Checked
        // up front (pass 59), before deploying the distributor /
        // curve / token, so a doomed launch fails cheaply instead of
        // after three deployments and a pair creation; only the
        // per-launch distributor/curve/token/pair collisions below
        // still have to wait until those addresses exist. The
        // permit/verifier/helper addresses are the ones cached in
        // setLaunchpad; the verifier's two kernels (derived CREATE
        // addresses, see VerifierKernels) apply only when a helper
        // was cached, which is what identifies a route-B verifier —
        // the precompile adapter creates no kernels, and its
        // nonce-1/2 CREATE addresses are unrelated accounts. The LP
        // recipient joins the list for the same reason (graduation
        // LP destination, typically a burn address). Creator ==
        // platform is deliberately NOT blocked: whether the platform
        // may launch its own token from the platform address is a
        // policy decision still pending with CC.
        if (
            params.creator == address(this) || params.creator == launchpad
                || params.creator == permitContract || params.creator == verifier
                || params.creator == takeover || params.creator == distributorDeployer
                || params.creator == launchDeployer || params.creator == pancakeFactory
                || params.creator == wbnb || params.creator == lpRecipient
                || (f1600Helper != address(0)
                    && (params.creator == f1600Helper
                        || VerifierKernels.isKernel(verifier, params.creator)))
                || _isChainSystemAddress(params.creator)
        ) revert InvalidParams();
        // Floor share sold on the curve; the rest is the LP reserve. Both
        // sides must be non-zero (BondingCurve.initialize also enforces
        // tokensForSale < supply), which rules out dust supplies where the
        // bps share rounds to nothing.
        uint256 tokensForSale = params.totalSupply / BPS_DENOMINATOR * tokensForSaleBps + params.totalSupply
            % BPS_DENOMINATOR * tokensForSaleBps / BPS_DENOMINATOR;
        if (tokensForSale < 2 || tokensForSale >= params.totalSupply) revert InvalidParams();
        // Graduation-reachability bound (pass 54): the supply floor
        // alone does not guarantee it under arbitrary factory
        // economics (tiny tokensForSaleBps, huge threshold). The
        // curve invariant reserveBnb * reserveToken >=
        // virtualBnbReserve * tokensForSale (floor rounding only
        // grows the product) means that with `remaining` BNB still
        // needed to graduate, a buy of exactly `remaining` quotes
        // floor(reserveToken * remaining / (virtual + threshold)).
        // The worst case is remaining == 1 wei; requiring
        // tokensForSale * virtual >= (virtual + threshold)^2 keeps
        // reserveToken above virtual + threshold even then, so the
        // final wei always buys >= 1 token-wei and graduation is
        // reachable from every reachable state — no partial-buy
        // sequence can strand the curve below the threshold with
        // zero quotes. Products stay far from overflow:
        // tokensForSale <= 1e30, virtual/threshold <= 1e6 ether.
        uint256 virtualPlusThreshold = virtualBnbReserve + graduationThreshold;
        if (tokensForSale * virtualBnbReserve < virtualPlusThreshold * virtualPlusThreshold) {
            revert InvalidParams();
        }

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
        (BondingCurve curve, TaxToken taxToken) = ILaunchDeployer(launchDeployer).deploy(
            address(this),
            virtualBnbReserve,
            tokensForSale,
            graduationThreshold,
            params.name,
            params.symbol,
            params.totalSupply,
            params.creator,
            address(distributor)
        );
        // Verify the externally deployed curve/token config (pass 51,
        // same class as the distributor check above): a buggy/swapped
        // deployer returning a curve with wrong economics or a token
        // naming another creator/tax recipient would otherwise be
        // wired silently for the token's whole life. Getters
        // reverting = fail closed. curve.initialize below re-checks
        // the token/curve binding and supply placement.
        if (
            address(curve) == address(taxToken) || address(curve) == address(distributor)
                || address(taxToken) == address(distributor) || curve.factory() != address(this)
                || curve.virtualBnbReserve() != virtualBnbReserve || curve.tokensForSale() != tokensForSale
                || curve.graduationThreshold() != graduationThreshold || taxToken.curve() != address(curve)
                || taxToken.factory() != address(this) || taxToken.taxRecipient() != address(distributor)
                || taxToken.creator() != params.creator || taxToken.totalSupply() != params.totalSupply
                || keccak256(bytes(taxToken.name())) != keccak256(bytes(params.name))
                || keccak256(bytes(taxToken.symbol())) != keccak256(bytes(params.symbol))
                || taxToken.balanceOf(address(curve)) != params.totalSupply
        ) revert InvalidParams();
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
        // Known-address creator collisions were already refused up
        // front (pass 59); what remains here is only what could not
        // be known before this launch deployed its contracts.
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

    /// @dev BSC system contracts (0x1000-0x1008, 0x2000), the EVM
    /// precompiles (0x01-0x0a), and the ML-DSA precompile (0x71):
    /// none has a token rescue path, so none may be platform, LP
    /// recipient, or creator (pass 53).
    function _isChainSystemAddress(address account) private pure returns (bool) {
        uint160 a = uint160(account);
        return (a >= 0x01 && a <= 0x0a) || a == 0x71 || (a >= 0x1000 && a <= 0x1008) || a == 0x2000;
    }
}
