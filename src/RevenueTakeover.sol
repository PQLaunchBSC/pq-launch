// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {VerifierKernels} from "./VerifierKernels.sol";

/// @notice Registry view of TokenFactory: which distributor belongs to a
/// launched token. Declared locally; this contract deliberately does not
/// import TokenFactory (the factory embeds the creation code of the
/// distributor/curve/token and has almost no EIP-170 margin left, so the
/// takeover logic lives here, in a standalone singleton, and the factory
/// only stores this contract's address).
interface ITakeoverFactory {
    function takeover() external view returns (address);
    function distributorOf(address token) external view returns (address);
    function launchpad() external view returns (address);
    function pancakeFactory() external view returns (address);
    function wbnb() external view returns (address);
    function lpRecipient() external view returns (address);
    function distributorDeployer() external view returns (address);
    function launchDeployer() external view returns (address);
}

/// @notice Launchpad -> LaunchPermit -> verifier chain, resolved at
/// proposal time so those system contracts join the beneficiary
/// blacklist (pass 38). All three pointers are immutable once wired.
interface ITakeoverLaunchpad {
    function permitContract() external view returns (address);
}

interface ITakeoverPermit {
    function verifier() external view returns (address);
}

/// @notice Route-B verifier's F1600 helper (pass 52): like the
/// verifier itself it has no token rescue path. The precompile
/// adapter (PrecompileVerifier) has no such getter, so the probe
/// is optional — a revert means "no helper to blacklist", while
/// the 0x71 precompile address is blacklisted unconditionally.
interface ITakeoverVerifier {
    function f1600Helper() external view returns (address);
}

/// @notice The slice of TaxDistributor the takeover needs.
interface ITakeoverDistributor {
    function token() external view returns (address);
    function takeover() external view returns (address);
    function creatorBeneficiary() external view returns (address);
    function platform() external view returns (address);
    function pending() external view returns (uint256 balance, uint256 creatorAmount, uint256 platformAmount);
    function distribute() external returns (uint256 creatorAmount, uint256 platformAmount);
    function setCreatorBeneficiary(address newBeneficiary) external;
}

/// @notice The slice of TaxToken the takeover needs. Voting locks real
/// tokens here via transferFrom; wallet-to-wallet transfers are untaxed,
/// so locked weight equals the amount sent.
interface ITakeoverToken {
    function totalSupply() external view returns (uint256);
    function balanceOf(address account) external view returns (uint256);
    function curve() external view returns (address);
    function pair() external view returns (address);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

/// @title RevenueTakeover
/// @notice Community takeover of a launched token's creator tax revenue
/// (item 1.5, requested by CC on 2026-12-27, ahead of permit issuance).
/// If a creator rugs or abandons a token, holders can vote to redirect
/// the creator's 70% share of the 1%/1% tax to a community beneficiary
/// (e.g. a community treasury multisig). The platform's 30% and the
/// split ratio never change; this contract can only move the creator
/// share's destination, via TaxDistributor.setCreatorBeneficiary, which
/// accepts calls from this contract only.
///
/// Rules (pass bar set by CC — 10% of supply was judged far too easy to
/// capture):
/// - Anyone may propose a new beneficiary for a factory-launched token.
/// - Voting lasts 3 days. Weight is tokens locked in this contract for
///   the vote (lock = vote; unlock after voting ends, win or lose).
///   Locking also kills flash-loan voting: borrowed tokens cannot be
///   both locked here and repaid in the same transaction.
/// - A proposal passes only if FOR votes reach at least 35% of total
///   supply AND at least two thirds of votes cast (FOR >= 2 * AGAINST).
///   Note the denominator is total supply, including tokens still in
///   the bonding curve / LP reserve / pair, so 35% is a deliberately
///   high bar that only a genuinely mobilized community clears.
/// - A passed proposal executes only after a 48-hour timelock counted
///   from the end of voting (public notice period; tax keeps flowing
///   to the old beneficiary meanwhile), and within a 14-day execution
///   window after that, after which it expires.
/// - Execution first flushes any accrued undistributed tax under the
///   old split, so the new beneficiary receives only revenue collected
///   after the takeover, then redirects the creator share.
/// - Proposal cooldown: the next proposal for a token may start no
///   earlier than 7 days after the previous voting ended (later if a
///   passed proposal was executed late), and never while a passed
///   proposal is still awaiting execution. This bounds griefing to one
///   doomed proposal per ~10 days per token; a successful takeover can
///   itself be superseded later by another vote under the same bar
///   (e.g. if the community multisig is compromised).
/// - Voters cannot switch sides within a proposal (they may add more
///   weight to the same side); locked tokens are withdrawable by their
///   owner once voting ends, regardless of outcome or execution.
///
/// Deployment order: deploy this contract, deploy TokenFactory with this
/// address, then the deployer calls `setFactory` once (contract-only,
/// irreversible — same wiring pattern as setConsumer/setLaunchpad).
/// Proposals verify on chain that the distributor really belongs to the
/// token and really names this contract as its takeover authority, so a
/// fake token/distributor pair cannot be voted on.
contract RevenueTakeover {
    /// @notice FOR votes must reach this share of total supply (CC:
    /// 35%, raised from an initial 25% idea; 10% was too easy).
    uint256 public constant FOR_SUPPLY_BPS = 3_500;
    uint256 private constant BPS_DENOMINATOR = 10_000;
    uint256 public constant VOTING_PERIOD = 3 days;
    uint256 public constant TIMELOCK = 48 hours;
    uint256 public constant PROPOSAL_COOLDOWN = 7 days;
    uint256 public constant EXECUTION_WINDOW = 14 days;

    enum Status {
        Voting,
        Timelock, // passed, waiting out the 48h notice period
        Executable, // passed, timelock over, inside execution window
        Executed,
        Failed, // voting ended without clearing the bar
        Expired // passed but never executed within the window
    }

    struct Proposal {
        address token;
        address distributor;
        address beneficiary;
        address proposer;
        uint64 votingEnd;
        uint256 totalSupply; // snapshot at proposal time
        uint256 forVotes;
        uint256 againstVotes;
        bool executed;
    }

    /// @notice Deployer; the only account that may wire the factory, once.
    address public immutable deployer;
    /// @notice TokenFactory registry used to resolve token -> distributor.
    address public factory;
    /// @notice Number of proposals ever created; ids start at 1.
    uint256 public proposalCount;
    mapping(uint256 id => Proposal) public proposals;
    /// @notice Latest proposal id per token (0 = none yet).
    mapping(address token => uint256 id) public latestProposalOf;
    /// @notice Earliest time the next proposal for a token may start.
    mapping(address token => uint256 timestamp) public nextProposalAt;
    /// @notice Tokens locked by a voter in a proposal, and their side.
    mapping(uint256 id => mapping(address voter => uint256 amount)) public lockedOf;
    mapping(uint256 id => mapping(address voter => bool support)) public votedFor;

    event FactorySet(address indexed factory);
    event ProposalCreated(
        uint256 indexed id, address indexed token, address indexed beneficiary, address proposer, uint256 votingEnd
    );
    event Voted(uint256 indexed id, address indexed voter, bool support, uint256 amount);
    event Withdrawn(uint256 indexed id, address indexed voter, uint256 amount);
    event Executed(uint256 indexed id, address indexed token, address indexed beneficiary);

    error ZeroAddress();
    error NotContract(address account);
    error InvalidParams();
    error NotDeployer(address caller);
    error FactoryAlreadySet(address factory);
    error WiringMismatch(address account);
    error NotWired();
    error UnknownToken(address token);
    error TokenMismatch();
    error CooldownActive(uint256 nextProposalAt);
    error ProposalPendingExecution(uint256 id);
    error UnknownProposal(uint256 id);
    error VotingClosed(uint256 id);
    error VotingStillOpen(uint256 id);
    error SideSwitch(uint256 id);
    error NothingLocked(uint256 id);
    error ProposalNotPassed(uint256 id);
    error TimelockActive(uint256 executeAfter);
    error ExecutionExpired(uint256 id);
    error AlreadyExecuted(uint256 id);
    error TransferFailed();

    constructor() {
        deployer = msg.sender;
    }

    /// @notice Wire the TokenFactory, exactly once, deployer-only.
    function setFactory(address factory_) external {
        if (msg.sender != deployer) revert NotDeployer(msg.sender);
        if (factory != address(0)) revert FactoryAlreadySet(factory);
        if (factory_ == address(0)) revert ZeroAddress();
        if (factory_.code.length == 0) revert NotContract(factory_);
        // Cross-check (pass 38): wiring is irreversible, so the factory
        // must name THIS contract as its takeover — a stale deployment
        // would brick every proposal or govern the wrong registry.
        try ITakeoverFactory(factory_).takeover() returns (address bound) {
            if (bound != address(this)) revert WiringMismatch(factory_);
        } catch {
            revert WiringMismatch(factory_);
        }
        factory = factory_;
        emit FactorySet(factory_);
    }

    /// @notice Propose redirecting `token`'s creator tax share to
    /// `beneficiary`. Permissionless; the cooldown and the 35% bar are
    /// the anti-spam / anti-capture mechanisms, not a proposer gate.
    function propose(address token, address beneficiary) external returns (uint256 id) {
        if (factory == address(0)) revert NotWired();
        if (token == address(0) || beneficiary == address(0)) revert ZeroAddress();
        address distributor = ITakeoverFactory(factory).distributorOf(token);
        if (distributor == address(0)) revert UnknownToken(token);
        ITakeoverDistributor dist = ITakeoverDistributor(distributor);
        // The distributor must really belong to this token and really
        // name this contract as its takeover authority; otherwise a
        // proposal here could never execute (or worse, execute against
        // a lookalike).
        if (dist.token() != token || dist.takeover() != address(this)) revert TokenMismatch();
        // Beneficiaries that would trap or leak the creator share are
        // rejected up front (security review pass 2): the pair (payouts
        // revert under the pre-graduation pair lock, blocking the
        // platform share too; after graduation they land as skimmable
        // excess), the curve / factory / launchpad (no token rescue
        // path, so the share would be locked forever), and the usual
        // no-op / self targets. TaxDistributor re-checks curve/pair at
        // execution time in case the pair registers after proposal.
        // Pass 7 extends the same class to the remaining system
        // addresses: PancakeSwap factory / WBNB / distributor deployer
        // have no token rescue path (share trapped forever), the LP
        // recipient is a burn/locker (share burned or trapped — a
        // community that truly wants to burn revenue can still propose
        // a plain burn address), and the platform address would merge
        // the creator 70% into the platform side, silently turning the
        // immutable 70/30 split into 100% platform. All are immutable
        // deployment config, so proposal-time rejection is sufficient;
        // TaxDistributor additionally re-checks the platform at
        // execution time as defense in depth.
        ITakeoverFactory fac = ITakeoverFactory(factory);
        ITakeoverToken tok = ITakeoverToken(token);
        // Pass 38: LaunchPermit and the verifier join the blacklist —
        // neither has a token rescue path, so the creator share would
        // lock forever. Resolved via the factory's launchpad (both
        // pointers immutable); an unwired launchpad or a launchpad
        // that cannot name its permit means the registry is
        // inconsistent, so fail closed instead of proposing blind.
        address launchpadAddr = fac.launchpad();
        if (launchpadAddr == address(0)) revert TokenMismatch();
        address permitAddr;
        address verifierAddr;
        try ITakeoverLaunchpad(launchpadAddr).permitContract() returns (address p) {
            permitAddr = p;
        } catch {
            revert TokenMismatch();
        }
        if (permitAddr == address(0)) revert TokenMismatch();
        try ITakeoverPermit(permitAddr).verifier() returns (address v) {
            verifierAddr = v;
        } catch {
            revert TokenMismatch();
        }
        if (verifierAddr == address(0)) revert TokenMismatch();
        // Pass 52: the verifier's F1600 helper joins the blacklist
        // (pass 51 added it to the platform/LP checks for the same
        // no-rescue-path reason), as does the ML-DSA precompile at
        // 0x71 — codeless, so it looks like an EOA in the UI, but
        // tokens sent there are locked just the same. The helper
        // probe tolerates a revert (precompile adapter has no
        // getter); a helper answer of zero is likewise no helper.
        address helperAddr;
        try ITakeoverVerifier(verifierAddr).f1600Helper() returns (address h) {
            helperAddr = h;
        } catch {
            helperAddr = address(0);
        }
        // The verifier's two arithmetic kernels (matrix65/forward65)
        // join the blacklist for the same no-rescue-path reason: they
        // are private immutables with no getters, so their addresses
        // are derived from the verifier's CREATE nonces 1 and 2 (see
        // VerifierKernels). Only when the helper probe answered —
        // that is what identifies a route-B verifier; the precompile
        // adapter creates no kernels to blacklist.
        if (
            beneficiary == token || beneficiary == distributor || beneficiary == address(this)
                || beneficiary == factory || beneficiary == fac.launchpad()
                || beneficiary == fac.pancakeFactory() || beneficiary == fac.wbnb()
                || beneficiary == fac.lpRecipient() || beneficiary == fac.distributorDeployer()
                || beneficiary == fac.launchDeployer()
                || beneficiary == permitAddr || beneficiary == verifierAddr
                || (helperAddr != address(0) && beneficiary == helperAddr)
                || (helperAddr != address(0) && VerifierKernels.isKernel(verifierAddr, beneficiary))
                || beneficiary == address(0x71)
                // Chain system contracts / precompiles (pass 53):
                // pass 52 blocked these in the frontend only, but
                // the on-chain blacklist exists precisely so a
                // beneficiary mistake is impossible regardless of
                // UI — creator tax paid to 0x1000 (BSC validator
                // set) or a precompile has no rescue path.
                || _isChainSystemAddress(beneficiary)
                || beneficiary == dist.platform() || beneficiary == tok.curve()
                || beneficiary == tok.pair() || beneficiary == dist.creatorBeneficiary()
        ) revert InvalidParams();

        uint256 cooldownEnd = nextProposalAt[token];
        if (block.timestamp < cooldownEnd) revert CooldownActive(cooldownEnd);
        uint256 prevId = latestProposalOf[token];
        if (prevId != 0) {
            Proposal storage prev = proposals[prevId];
            if (
                !prev.executed && _passed(prev)
                    && block.timestamp <= uint256(prev.votingEnd) + TIMELOCK + EXECUTION_WINDOW
            ) revert ProposalPendingExecution(prevId);
        }

        id = ++proposalCount;
        uint64 votingEnd = uint64(block.timestamp + VOTING_PERIOD);
        proposals[id] = Proposal({
            token: token,
            distributor: distributor,
            beneficiary: beneficiary,
            proposer: msg.sender,
            votingEnd: votingEnd,
            totalSupply: ITakeoverToken(token).totalSupply(),
            forVotes: 0,
            againstVotes: 0,
            executed: false
        });
        latestProposalOf[token] = id;
        nextProposalAt[token] = uint256(votingEnd) + PROPOSAL_COOLDOWN;
        emit ProposalCreated(id, token, beneficiary, msg.sender, votingEnd);
    }

    /// @notice Vote by locking `amount` tokens until voting ends.
    /// Requires a prior ERC-20 approval to this contract. Adding weight
    /// to the same side is allowed; switching sides is not.
    function vote(uint256 id, bool support, uint256 amount) external {
        Proposal storage p = _proposal(id);
        if (block.timestamp >= p.votingEnd) revert VotingClosed(id);
        if (amount == 0) revert InvalidParams();
        uint256 already = lockedOf[id][msg.sender];
        if (already != 0 && votedFor[id][msg.sender] != support) revert SideSwitch(id);

        lockedOf[id][msg.sender] = already + amount;
        votedFor[id][msg.sender] = support;
        if (support) {
            p.forVotes += amount;
        } else {
            p.againstVotes += amount;
        }
        // Credit only what actually arrives (security review pass 4):
        // wallet-to-wallet transfers are untaxed, but a market contract
        // (curve/pair) as voter would be taxed 1% on the way in, so
        // crediting the gross amount would overstate both the tally and
        // the withdrawable lock and leave the last withdrawer short.
        // The real curve/pair never approve or vote, but the accounting
        // must not depend on that. Any shortfall reverts the whole vote.
        ITakeoverToken tok = ITakeoverToken(p.token);
        uint256 balanceBefore = tok.balanceOf(address(this));
        if (!tok.transferFrom(msg.sender, address(this), amount)) {
            revert TransferFailed();
        }
        if (tok.balanceOf(address(this)) != balanceBefore + amount) {
            revert TransferFailed();
        }
        emit Voted(id, msg.sender, support, amount);
    }

    /// @notice Withdraw locked tokens after voting ends, any outcome.
    function withdraw(uint256 id) external returns (uint256 amount) {
        Proposal storage p = _proposal(id);
        if (block.timestamp < p.votingEnd) revert VotingStillOpen(id);
        amount = lockedOf[id][msg.sender];
        if (amount == 0) revert NothingLocked(id);
        lockedOf[id][msg.sender] = 0;
        if (!ITakeoverToken(p.token).transfer(msg.sender, amount)) revert TransferFailed();
        emit Withdrawn(id, msg.sender, amount);
    }

    /// @notice Execute a passed proposal after the 48h timelock.
    /// Permissionless. Accrued tax is flushed under the old split first,
    /// so only future revenue goes to the new beneficiary; the platform
    /// share is untouched throughout.
    function execute(uint256 id) external {
        Proposal storage p = _proposal(id);
        if (p.executed) revert AlreadyExecuted(id);
        if (block.timestamp < p.votingEnd) revert VotingStillOpen(id);
        if (!_passed(p)) revert ProposalNotPassed(id);
        uint256 executeAfter = uint256(p.votingEnd) + TIMELOCK;
        if (block.timestamp < executeAfter) revert TimelockActive(executeAfter);
        if (block.timestamp > executeAfter + EXECUTION_WINDOW) revert ExecutionExpired(id);

        p.executed = true;
        ITakeoverDistributor dist = ITakeoverDistributor(p.distributor);
        (uint256 accrued,,) = dist.pending();
        if (accrued != 0) dist.distribute();
        dist.setCreatorBeneficiary(p.beneficiary);

        uint256 cooldownEnd = block.timestamp + PROPOSAL_COOLDOWN;
        if (cooldownEnd > nextProposalAt[p.token]) nextProposalAt[p.token] = cooldownEnd;
        emit Executed(id, p.token, p.beneficiary);
    }

    /// @notice Whether a proposal cleared both bars: FOR >= 35% of total
    /// supply and FOR >= two thirds of votes cast. Meaningful only once
    /// voting has ended (tallies can still move before that).
    function passed(uint256 id) external view returns (bool) {
        return _passed(_proposal(id));
    }

    /// @notice FOR votes needed to clear the 35%-of-supply bar.
    function forVotesNeeded(uint256 id) external view returns (uint256) {
        return _forVotesNeeded(_proposal(id).totalSupply);
    }

    function status(uint256 id) external view returns (Status) {
        Proposal storage p = _proposal(id);
        if (p.executed) return Status.Executed;
        if (block.timestamp < p.votingEnd) return Status.Voting;
        if (!_passed(p)) return Status.Failed;
        uint256 executeAfter = uint256(p.votingEnd) + TIMELOCK;
        if (block.timestamp < executeAfter) return Status.Timelock;
        if (block.timestamp > executeAfter + EXECUTION_WINDOW) return Status.Expired;
        return Status.Executable;
    }

    /// @dev BSC system contracts (0x1000-0x1008, 0x2000) and the
    /// EVM precompiles (0x01-0x0a): none has a token rescue path,
    /// so none may receive the creator share (pass 53; mirrors the
    /// frontend's chainSystemAddressLabel, pass 52). 0x71 is
    /// checked separately at the call site.
    function _isChainSystemAddress(address account) private pure returns (bool) {
        uint160 a = uint160(account);
        return (a >= 0x01 && a <= 0x0a) || (a >= 0x1000 && a <= 0x1008) || a == 0x2000;
    }

    function _proposal(uint256 id) private view returns (Proposal storage p) {
        if (id == 0 || id > proposalCount) revert UnknownProposal(id);
        p = proposals[id];
    }

    function _passed(Proposal storage p) private view returns (bool) {
        // FOR >= 2/3 of votes cast  <=>  FOR >= 2 * AGAINST.
        return p.forVotes >= _forVotesNeeded(p.totalSupply) && p.forVotes >= 2 * p.againstVotes;
    }

    /// @dev ceil(totalSupply * 3500 / 10_000), overflow-safe.
    function _forVotesNeeded(uint256 totalSupply) private pure returns (uint256) {
        uint256 whole = totalSupply / BPS_DENOMINATOR * FOR_SUPPLY_BPS;
        uint256 rest = totalSupply % BPS_DENOMINATOR * FOR_SUPPLY_BPS;
        return whole + (rest + BPS_DENOMINATOR - 1) / BPS_DENOMINATOR;
    }
}
