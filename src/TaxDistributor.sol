// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @notice Minimal view of TaxToken the distributor needs for wiring
/// checks and payouts. Declared locally so this contract does not depend
/// on the full TaxToken source.
interface ITaxTokenView {
    function taxRecipient() external view returns (address);
    function creator() external view returns (address);
    function curve() external view returns (address);
    function pair() external view returns (address);
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @title TaxDistributor
/// @notice Per-token recipient of the 1% buy / 1% sell tax (item 1 of
/// the order of attack confirmed by CC on 2026-12-27). TaxToken sends
/// tax here in token on every taxed trade; anyone may call `distribute`
/// to split the accumulated balance between the token creator and the
/// platform. There is no owner and no way to change the platform or
/// the split after deployment. The one exception (item 1.5, CC
/// 2026-12-27): the creator share's destination (`creatorBeneficiary`,
/// initially the creator) can be redirected by the RevenueTakeover
/// contract after a holder vote clears the 35%-of-supply bar, so a
/// community can take over revenue from a creator who rugs/abandons.
///
/// Wiring order (same two-step pattern as BondingCurve): the factory
/// deploys this distributor first, then the TaxToken with this contract
/// as its immutable `taxRecipient`, then calls `initialize(token)` once.
/// Initialize verifies on chain that the token really names this
/// contract as its tax recipient and the same creator, so a wrong or
/// fake token cannot be wired in.
///
/// The creator/platform split ratio is a constructor input, not a
/// preset: CC has fixed only the 1% / 1% tax rates so far, and the
/// factory will supply the chosen share at launch. Rounding dust goes
/// to the platform (creator share is floored).
///
/// Notes: tokens sent here directly (not via tax) are split the same
/// way. There is deliberately no rescue path — with no owner, nobody
/// can sweep this contract, including for mistakenly sent assets.
contract TaxDistributor {
    uint256 private constant BPS_DENOMINATOR = 10_000;

    /// @notice Factory that deployed this distributor; the only initializer.
    address public immutable factory;
    /// @notice Token creator receiving `creatorShareBps` of the tax.
    address public immutable creator;
    /// @notice Platform receiving the remainder of the tax.
    address public immutable platform;
    /// @notice Creator share in basis points (0..10_000), fixed at deploy.
    uint256 public immutable creatorShareBps;
    /// @notice RevenueTakeover singleton; the only caller allowed to
    /// redirect the creator share (after a passed holder vote).
    address public immutable takeover;

    /// @notice Current destination of the creator share. Starts as the
    /// creator; RevenueTakeover may redirect it to a community
    /// beneficiary. The platform share is never redirected.
    address public creatorBeneficiary;

    /// @notice The TaxToken this distributor collects for; set once.
    ITaxTokenView public token;
    /// @notice Cumulative amounts paid out, for indexers / frontend.
    uint256 public totalToCreator;
    uint256 public totalToPlatform;

    event Initialized(address indexed token);
    event Distributed(uint256 creatorAmount, uint256 platformAmount);
    event CreatorBeneficiaryChanged(address indexed oldBeneficiary, address indexed newBeneficiary);

    error ZeroAddress();
    error NotContract(address account);
    error InvalidParams();
    error NotFactory(address caller);
    error AlreadyInitialized();
    error NotInitialized();
    error TokenMismatch();
    error NothingToDistribute();
    error TransferFailed();
    error NotTakeover(address caller);

    constructor(address factory_, address creator_, address platform_, uint256 creatorShareBps_, address takeover_) {
        if (factory_ == address(0) || creator_ == address(0) || platform_ == address(0) || takeover_ == address(0)) {
            revert ZeroAddress();
        }
        // The factory is the only initializer and the takeover contract
        // can redirect the creator share; EOAs in either seat could wire
        // in a token of their choosing or steal the revenue, so require
        // contracts like the other wiring points in this codebase.
        if (factory_.code.length == 0) revert NotContract(factory_);
        if (takeover_.code.length == 0) revert NotContract(takeover_);
        if (creatorShareBps_ > BPS_DENOMINATOR) revert InvalidParams();
        factory = factory_;
        creator = creator_;
        platform = platform_;
        creatorShareBps = creatorShareBps_;
        takeover = takeover_;
        creatorBeneficiary = creator_;
    }

    /// @notice Redirect the creator share to a community beneficiary.
    /// RevenueTakeover-only, and only after its holder vote has passed
    /// (35% of supply FOR + two thirds of votes cast + 48h timelock;
    /// enforcement lives there). The platform share and split are
    /// untouched. RevenueTakeover flushes accrued tax under the old
    /// beneficiary before calling this, so only future tax is redirected.
    function setCreatorBeneficiary(address newBeneficiary) external {
        if (msg.sender != takeover) revert NotTakeover(msg.sender);
        if (newBeneficiary == address(0)) revert ZeroAddress();
        // Defense in depth behind RevenueTakeover's proposal-time check
        // (security review pass 2): never aim the creator share at a
        // contract that traps or leaks it — this distributor / the token
        // / the takeover / the factory (no rescue path), the curve
        // (locked, breaks its balance invariant upward), or the pair
        // (payouts revert under the pre-graduation pair lock, blocking
        // the platform share too; after graduation they are skimmable
        // excess). Checked here, at execution time, so a pair that
        // registered after the proposal is still caught.
        // Pass 7: also never the platform address — that would merge
        // the creator 70% into the platform side and turn the
        // immutable 70/30 split into 100% platform. (The remaining
        // system addresses — PancakeSwap factory, WBNB, LP recipient,
        // distributor deployer, launchpad — are rejected at proposal
        // time by RevenueTakeover, which can read them from the
        // factory; they are immutable config, so they cannot drift
        // between proposal and execution the way the pair can.)
        if (
            newBeneficiary == address(this) || newBeneficiary == address(token)
                || newBeneficiary == takeover || newBeneficiary == factory
                || newBeneficiary == platform
        ) revert InvalidParams();
        if (address(token) != address(0)) {
            if (newBeneficiary == token.curve() || newBeneficiary == token.pair()) {
                revert InvalidParams();
            }
        }
        emit CreatorBeneficiaryChanged(creatorBeneficiary, newBeneficiary);
        creatorBeneficiary = newBeneficiary;
    }

    /// @notice Bind the TaxToken, exactly once, factory-only. The token
    /// must name this contract as its tax recipient and the same creator
    /// this distributor was deployed for.
    function initialize(ITaxTokenView token_) external {
        if (msg.sender != factory) revert NotFactory(msg.sender);
        if (address(token) != address(0)) revert AlreadyInitialized();
        if (address(token_) == address(0)) revert ZeroAddress();
        if (address(token_).code.length == 0) revert NotContract(address(token_));
        if (token_.taxRecipient() != address(this) || token_.creator() != creator) {
            revert TokenMismatch();
        }
        token = token_;
        emit Initialized(address(token_));
    }

    /// @notice What `distribute` would pay out right now.
    function pending() external view returns (uint256 balance, uint256 creatorAmount, uint256 platformAmount) {
        if (address(token) == address(0)) revert NotInitialized();
        balance = token.balanceOf(address(this));
        (creatorAmount, platformAmount) = _split(balance);
    }

    /// @notice Split the whole accumulated tax balance between the
    /// creator beneficiary (creator, or community after a takeover)
    /// and platform. Permissionless: the recipients and ratio are fixed,
    /// so the caller cannot influence where funds go. Payout transfers
    /// are tax-exempt (TaxToken exempts its tax recipient), so both
    /// sides receive the exact split amounts. If either transfer fails
    /// the whole call reverts and nothing is paid.
    function distribute() external returns (uint256 creatorAmount, uint256 platformAmount) {
        if (address(token) == address(0)) revert NotInitialized();
        uint256 balance = token.balanceOf(address(this));
        if (balance == 0) revert NothingToDistribute();
        (creatorAmount, platformAmount) = _split(balance);

        totalToCreator += creatorAmount;
        totalToPlatform += platformAmount;
        if (creatorAmount != 0 && !token.transfer(creatorBeneficiary, creatorAmount)) {
            revert TransferFailed();
        }
        if (platformAmount != 0 && !token.transfer(platform, platformAmount)) {
            revert TransferFailed();
        }
        emit Distributed(creatorAmount, platformAmount);
    }

    /// @dev Creator share floored, dust to the platform; overflow-safe
    /// for any balance (same decomposition as TaxToken's tax math).
    function _split(uint256 balance) private view returns (uint256 creatorAmount, uint256 platformAmount) {
        creatorAmount =
            balance / BPS_DENOMINATOR * creatorShareBps + balance % BPS_DENOMINATOR * creatorShareBps / BPS_DENOMINATOR;
        platformAmount = balance - creatorAmount;
    }
}

/// @notice Deployment seam for TaxDistributor. TokenFactory embeds the
/// creation code of everything it `new`s; with curve + token + distributor
/// it exceeded EIP-170 once the takeover wiring landed (24,912 B), so
/// distributor creation lives in this standalone deployer and the factory
/// only calls it. `deploy` is permissionless by design: a distributor is
/// inert until the named factory initializes it (factory-only) and the
/// factory registry records it, so rogue deployments cannot collect tax
/// from, or be voted on for, any launched token.
interface ITaxDistributorDeployer {
    function deploy(address factory, address creator, address platform, uint256 creatorShareBps, address takeover)
        external
        returns (TaxDistributor);
}

contract TaxDistributorDeployer is ITaxDistributorDeployer {
    function deploy(address factory, address creator, address platform, uint256 creatorShareBps, address takeover)
        external
        returns (TaxDistributor)
    {
        return new TaxDistributor(factory, creator, platform, creatorShareBps, takeover);
    }
}
