// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {TaxToken} from "../src/TaxToken.sol";
import {TaxDistributor, ITaxTokenView} from "../src/TaxDistributor.sol";
import {RevenueTakeover} from "../src/RevenueTakeover.sol";

/// @dev Stand-in curve: only needs code at the address; tests prank it
/// to fund holders (curve -> holder is a taxed buy, 1% to distributor).
contract MockTakeoverCurve {}

/// @dev Launchpad/permit views RevenueTakeover resolves for the
/// beneficiary blacklist (pass 38).
contract MockTakeoverLaunchpad {
    address public permitContract;

    function setPermit(address permit_) external {
        permitContract = permit_;
    }
}

contract MockTakeoverPermit {
    address public verifier;

    function setVerifier(address verifier_) external {
        verifier = verifier_;
    }
}

/// @dev Route-B verifier stand-in exposing the F1600 helper (pass 52).
contract MockTakeoverVerifier {
    address public f1600Helper;

    function setHelper(address helper_) external {
        f1600Helper = helper_;
    }
}

/// @dev Stand-in TokenFactory registry: token -> distributor mapping.
contract MockTakeoverFactory {
    mapping(address token => address distributor) public distributorOf;
    address public takeover;
    address public launchpad;

    function setTakeover(address takeover_) external {
        takeover = takeover_;
    }
    address public pancakeFactory;
    address public wbnb;
    address public lpRecipient;
    address public distributorDeployer;
    address public launchDeployer;

    function set(address token, address distributor) external {
        distributorOf[token] = distributor;
    }

    function setLaunchpad(address launchpad_) external {
        launchpad = launchpad_;
    }

    function setSystem(address pancakeFactory_, address wbnb_, address lpRecipient_, address distributorDeployer_)
        external
    {
        pancakeFactory = pancakeFactory_;
        wbnb = wbnb_;
        lpRecipient = lpRecipient_;
        distributorDeployer = distributorDeployer_;
    }
}

contract RevenueTakeoverTest is Test {
    uint256 internal constant SUPPLY = 1_000_000 ether; // 35% = 350_000 ether
    // Explicit timestamps: the IR optimizer may cache block.timestamp
    // reads across vm.warp, so tests never warp relative to it twice.
    uint256 internal constant T0 = 1_800_000_000;

    MockTakeoverCurve internal curve;
    MockTakeoverFactory internal factory;
    MockTakeoverLaunchpad internal launchpadView;
    MockTakeoverPermit internal permitView;
    MockTakeoverVerifier internal verifierMock;
    MockTakeoverCurve internal helperMock;
    RevenueTakeover internal takeover;
    TaxDistributor internal distributor;
    TaxToken internal token;

    address internal creator = address(0xC0FFEE);
    address internal platform = address(0xB1A7F0);
    address internal community = address(0xC044);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);
    address internal carol = address(0xCA401);

    function setUp() public {
        vm.warp(T0);
        curve = new MockTakeoverCurve();
        factory = new MockTakeoverFactory();
        takeover = new RevenueTakeover();
        distributor = new TaxDistributor(address(factory), creator, platform, 7_000, address(takeover));
        token = new TaxToken(
            "Quantum Cat", "QCAT", SUPPLY, creator, address(curve), address(factory), address(distributor)
        );
        vm.prank(address(factory));
        distributor.initialize(ITaxTokenView(address(token)));
        factory.set(address(token), address(distributor));
        factory.setTakeover(address(takeover));
        launchpadView = new MockTakeoverLaunchpad();
        permitView = new MockTakeoverPermit();
        verifierMock = new MockTakeoverVerifier();
        helperMock = new MockTakeoverCurve();
        verifierMock.setHelper(address(helperMock));
        permitView.setVerifier(address(verifierMock));
        launchpadView.setPermit(address(permitView));
        factory.setLaunchpad(address(launchpadView));
        takeover.setFactory(address(factory));

        // Fund holders from the curve (1% buy tax): alice 396k, bob 198k.
        _fund(alice, 400_000 ether);
        _fund(bob, 200_000 ether);
    }

    function _fund(address holder, uint256 gross) internal {
        vm.prank(address(curve));
        token.transfer(holder, gross);
    }

    function _vote(address voter, uint256 id, bool support, uint256 amount) internal {
        vm.prank(voter);
        token.approve(address(takeover), amount);
        vm.prank(voter);
        takeover.vote(id, support, amount);
    }

    function _proposeAndPass() internal returns (uint256 id) {
        id = takeover.propose(address(token), community);
        _vote(alice, id, true, 360_000 ether); // > 35% of supply
        _vote(bob, id, false, 100_000 ether); // FOR >= 2x AGAINST
    }

    function test_takeoverEndToEnd() public {
        uint256 id = _proposeAndPass();
        assertEq(takeover.forVotesNeeded(id), 350_000 ether);
        assertTrue(uint256(takeover.status(id)) == uint256(RevenueTakeover.Status.Voting));

        // Locked tokens cannot leave during voting.
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.VotingStillOpen.selector, id));
        takeover.withdraw(id);

        // Voting ends: passed, but the 48h timelock blocks execution and
        // revenue still belongs to the creator meanwhile.
        vm.warp(T0 + 3 days);
        assertTrue(takeover.passed(id));
        assertTrue(uint256(takeover.status(id)) == uint256(RevenueTakeover.Status.Timelock));
        vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.TimelockActive.selector, T0 + 3 days + 48 hours));
        takeover.execute(id);
        assertEq(distributor.creatorBeneficiary(), creator);

        // Voters can unlock during the timelock.
        uint256 aliceBefore = token.balanceOf(alice);
        vm.prank(alice);
        takeover.withdraw(id);
        assertEq(token.balanceOf(alice), aliceBefore + 360_000 ether);

        // After 48h anyone executes. Accrued tax flushes under the old
        // split (creator 70 / platform 30); community gets nothing yet.
        vm.warp(T0 + 3 days + 48 hours);
        assertTrue(uint256(takeover.status(id)) == uint256(RevenueTakeover.Status.Executable));
        uint256 accrued = token.balanceOf(address(distributor));
        assertTrue(accrued > 0);
        vm.prank(carol);
        takeover.execute(id);
        assertEq(distributor.creatorBeneficiary(), community);
        assertEq(token.balanceOf(creator), accrued * 7_000 / 10_000);
        assertEq(token.balanceOf(platform), accrued - accrued * 7_000 / 10_000);
        assertEq(token.balanceOf(community), 0);
        assertTrue(uint256(takeover.status(id)) == uint256(RevenueTakeover.Status.Executed));

        vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.AlreadyExecuted.selector, id));
        takeover.execute(id);

        // New tax now flows 70% to the community, 30% platform as before.
        uint256 platformBefore = token.balanceOf(platform);
        _fund(carol, 10_000 ether); // 100 ether tax
        distributor.distribute();
        assertEq(token.balanceOf(community), 70 ether);
        assertEq(token.balanceOf(platform), platformBefore + 30 ether);
    }

    function test_below35PercentFailsEvenUnanimous() public {
        uint256 id = takeover.propose(address(token), community);
        _vote(alice, id, true, 349_999 ether); // 100% of cast, < 35% supply
        vm.warp(T0 + 3 days + 48 hours);
        assertFalse(takeover.passed(id));
        assertTrue(uint256(takeover.status(id)) == uint256(RevenueTakeover.Status.Failed));
        vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.ProposalNotPassed.selector, id));
        takeover.execute(id);
        assertEq(distributor.creatorBeneficiary(), creator);

        // Locked tokens come back after a failed vote.
        vm.prank(alice);
        takeover.withdraw(id);
        assertEq(token.balanceOf(alice), 396_000 ether);
    }

    function test_twoThirdsBarFails() public {
        uint256 id = takeover.propose(address(token), community);
        _vote(alice, id, true, 360_000 ether); // clears 35%
        _vote(bob, id, false, 198_000 ether); // but FOR < 2x AGAINST
        vm.warp(T0 + 3 days);
        assertFalse(takeover.passed(id));
    }

    function test_exactBoundariesPass() public {
        uint256 id = takeover.propose(address(token), community);
        _vote(alice, id, true, 350_000 ether); // exactly 35% of supply
        _vote(bob, id, false, 175_000 ether); // exactly one third of cast
        vm.warp(T0 + 3 days);
        assertTrue(takeover.passed(id));
    }

    function test_voteRules() public {
        uint256 id = takeover.propose(address(token), community);
        // Zero amount.
        vm.prank(alice);
        vm.expectRevert(RevenueTakeover.InvalidParams.selector);
        takeover.vote(id, true, 0);
        // No approval -> transferFrom reverts, nothing locked.
        vm.prank(alice);
        vm.expectRevert();
        takeover.vote(id, true, 1 ether);
        assertEq(takeover.lockedOf(id, alice), 0);

        _vote(alice, id, true, 10_000 ether);
        // Adding to the same side is fine; switching is not.
        _vote(alice, id, true, 5_000 ether);
        assertEq(takeover.lockedOf(id, alice), 15_000 ether);
        vm.prank(alice);
        token.approve(address(takeover), 1 ether);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.SideSwitch.selector, id));
        takeover.vote(id, false, 1 ether);

        // Voting after the period reverts; withdraw works once.
        vm.warp(T0 + 3 days);
        vm.prank(bob);
        token.approve(address(takeover), 1 ether);
        vm.prank(bob);
        vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.VotingClosed.selector, id));
        takeover.vote(id, true, 1 ether);
        vm.prank(alice);
        takeover.withdraw(id);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.NothingLocked.selector, id));
        takeover.withdraw(id);
        vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.UnknownProposal.selector, 999));
        takeover.withdraw(999);
    }

    function test_cooldownAndPendingExecution() public {
        uint256 id = _proposeAndPass();
        // While voting / timelock / cooldown, no new proposal.
        uint256 nextAt = takeover.nextProposalAt(address(token));
        vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.CooldownActive.selector, nextAt));
        takeover.propose(address(token), carol);

        // Cooldown (votingEnd + 7d) over but passed proposal still
        // executable: still blocked until executed or expired.
        vm.warp(nextAt);
        vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.ProposalPendingExecution.selector, id));
        takeover.propose(address(token), carol);

        takeover.execute(id);
        // Executing late pushes the cooldown out 7 days from execution.
        uint256 nextAt2 = takeover.nextProposalAt(address(token));
        assertEq(nextAt2, nextAt + 7 days);
        vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.CooldownActive.selector, nextAt2));
        takeover.propose(address(token), carol);
        vm.warp(nextAt2);
        uint256 id2 = takeover.propose(address(token), carol);
        assertEq(id2, id + 1);
    }

    function test_failedProposalCooldown() public {
        takeover.propose(address(token), community);
        uint256 nextAt = takeover.nextProposalAt(address(token));
        vm.warp(T0 + 3 days); // voting over, failed (no votes)
        vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.CooldownActive.selector, nextAt));
        takeover.propose(address(token), community);
        vm.warp(nextAt);
        takeover.propose(address(token), community);
    }

    function test_executionExpiry() public {
        uint256 id = _proposeAndPass();
        vm.warp(T0 + 3 days + 48 hours + 14 days + 1);
        assertTrue(uint256(takeover.status(id)) == uint256(RevenueTakeover.Status.Expired));
        vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.ExecutionExpired.selector, id));
        takeover.execute(id);
        assertEq(distributor.creatorBeneficiary(), creator);
        // A fresh proposal may start after expiry.
        takeover.propose(address(token), community);
    }

    function test_proposeValidationAndWiring() public {
        vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.UnknownToken.selector, carol));
        takeover.propose(carol, community);
        vm.expectRevert(RevenueTakeover.ZeroAddress.selector);
        takeover.propose(address(token), address(0));
        // No-op / trapping beneficiaries rejected.
        vm.expectRevert(RevenueTakeover.InvalidParams.selector);
        takeover.propose(address(token), creator); // already the beneficiary
        vm.expectRevert(RevenueTakeover.InvalidParams.selector);
        takeover.propose(address(token), address(token));
        vm.expectRevert(RevenueTakeover.InvalidParams.selector);
        takeover.propose(address(token), address(distributor));
        vm.expectRevert(RevenueTakeover.InvalidParams.selector);
        takeover.propose(address(token), address(takeover));
        // Trapping / leaking beneficiaries rejected (review pass 2):
        // curve and factory/launchpad have no token rescue path; pair
        // payouts revert pre-graduation and are skimmable afterwards.
        vm.expectRevert(RevenueTakeover.InvalidParams.selector);
        takeover.propose(address(token), address(curve));
        vm.expectRevert(RevenueTakeover.InvalidParams.selector);
        takeover.propose(address(token), address(factory));
        MockTakeoverLaunchpad launchpadMock = new MockTakeoverLaunchpad();
        launchpadMock.setPermit(address(permitView));
        factory.setLaunchpad(address(launchpadMock));
        vm.expectRevert(RevenueTakeover.InvalidParams.selector);
        takeover.propose(address(token), address(launchpadMock));
        MockTakeoverCurve pairMock = new MockTakeoverCurve();
        vm.prank(address(factory));
        token.setPair(address(pairMock));
        vm.expectRevert(RevenueTakeover.InvalidParams.selector);
        takeover.propose(address(token), address(pairMock));
        // Pass 7: remaining system addresses rejected too — PancakeSwap
        // factory / WBNB / distributor deployer trap the share, the LP
        // recipient burns/traps it, and the platform address would
        // merge the creator 70% into the platform side (100% platform).
        MockTakeoverCurve pancakeMock = new MockTakeoverCurve();
        MockTakeoverCurve wbnbMock = new MockTakeoverCurve();
        MockTakeoverCurve lpMock = new MockTakeoverCurve();
        MockTakeoverCurve deployerMock = new MockTakeoverCurve();
        factory.setSystem(address(pancakeMock), address(wbnbMock), address(lpMock), address(deployerMock));
        address[5] memory systemBad =
            [address(pancakeMock), address(wbnbMock), address(lpMock), address(deployerMock), platform];
        for (uint256 i = 0; i < systemBad.length; i++) {
            vm.expectRevert(RevenueTakeover.InvalidParams.selector);
            takeover.propose(address(token), systemBad[i]);
        }
        // Pass 38: permit + verifier are blacklisted too (no rescue path).
        vm.expectRevert(RevenueTakeover.InvalidParams.selector);
        takeover.propose(address(token), address(permitView));
        vm.expectRevert(RevenueTakeover.InvalidParams.selector);
        takeover.propose(address(token), address(verifierMock));
        // Pass 52: the verifier's F1600 helper and the ML-DSA
        // precompile (0x71, codeless like an EOA) trap the share too.
        vm.expectRevert(RevenueTakeover.InvalidParams.selector);
        takeover.propose(address(token), address(helperMock));
        // The verifier's two kernels (private immutables, no
        // getters, no rescue path) are blacklisted via their CREATE
        // addresses: verifier nonces 1 and 2, derived inline here so
        // the test does not just mirror the library it checks (the
        // real-verifier codehash pin lives in TokenFactory.t.sol).
        for (uint8 nonce = 1; nonce <= 2; nonce++) {
            address kernel = address(
                uint160(
                    uint256(
                        keccak256(
                            abi.encodePacked(bytes1(0xd6), bytes1(0x94), address(verifierMock), nonce)
                        )
                    )
                )
            );
            vm.expectRevert(RevenueTakeover.InvalidParams.selector);
            takeover.propose(address(token), kernel);
        }
        vm.expectRevert(RevenueTakeover.InvalidParams.selector);
        takeover.propose(address(token), address(0x71));
        // Pass 53: BSC system contracts and EVM precompiles are
        // blacklisted on chain too (pass 52 blocked them in the
        // frontend only).
        address[5] memory chainSystem =
            [address(0x1000), address(0x1008), address(0x2000), address(0x01), address(0x0a)];
        for (uint256 i = 0; i < chainSystem.length; i++) {
            vm.expectRevert(RevenueTakeover.InvalidParams.selector);
            takeover.propose(address(token), chainSystem[i]);
        }
        // A verifier without f1600Helper() (precompile adapter)
        // still proposes: the probe tolerates the revert.
        MockTakeoverCurve bareVerifier = new MockTakeoverCurve();
        permitView.setVerifier(address(bareVerifier));
        vm.expectRevert(RevenueTakeover.InvalidParams.selector);
        takeover.propose(address(token), address(bareVerifier));
        permitView.setVerifier(address(verifierMock));
        // A normal beneficiary still proposes fine.
        takeover.propose(address(token), community);

        // setFactory: deployer-only, contract-only, exactly once.
        RevenueTakeover fresh = new RevenueTakeover();
        vm.expectRevert(RevenueTakeover.NotWired.selector);
        fresh.propose(address(token), community);
        vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.NotContract.selector, alice));
        fresh.setFactory(alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.NotDeployer.selector, alice));
        fresh.setFactory(address(factory));
        // Pass 38: factory names the original takeover, not fresh.
        vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.WiringMismatch.selector, address(factory)));
        fresh.setFactory(address(factory));
        assertEq(fresh.factory(), address(0));
        factory.setTakeover(address(fresh));
        fresh.setFactory(address(factory));
        factory.setTakeover(address(takeover));
        vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.FactoryAlreadySet.selector, address(factory)));
        fresh.setFactory(address(factory));
        // This fresh takeover is not the distributor's authority: its
        // proposals are rejected up front instead of never executing.
        vm.expectRevert(RevenueTakeover.TokenMismatch.selector);
        fresh.propose(address(token), community);
    }

    /// @dev The kernel blacklist is gated on the f1600Helper probe:
    /// a verifier without it (precompile adapter) creates no
    /// kernels, so its nonce-1 CREATE address is an ordinary
    /// account and must stay proposable.
    function test_kernelBlacklistOnlyForRouteBVerifier() public {
        MockTakeoverCurve bareVerifier = new MockTakeoverCurve();
        permitView.setVerifier(address(bareVerifier));
        address wouldBeKernel = address(
            uint160(
                uint256(keccak256(abi.encodePacked(bytes1(0xd6), bytes1(0x94), address(bareVerifier), uint8(1))))
            )
        );
        takeover.propose(address(token), wouldBeKernel);
    }

    function test_secondTakeoverSupersedesFirst() public {
        uint256 id = _proposeAndPass();
        vm.warp(T0 + 3 days + 48 hours);
        takeover.execute(id);
        assertEq(distributor.creatorBeneficiary(), community);
        vm.prank(alice);
        takeover.withdraw(id);
        vm.prank(bob);
        takeover.withdraw(id);

        // Community multisig compromised: same bar can move it again.
        uint256 nextAt = takeover.nextProposalAt(address(token));
        vm.warp(nextAt);
        uint256 id2 = takeover.propose(address(token), carol);
        _vote(alice, id2, true, 360_000 ether);
        vm.warp(nextAt + 3 days + 48 hours);
        takeover.execute(id2);
        assertEq(distributor.creatorBeneficiary(), carol);
    }

    /// @dev Security review pass 4: vote weight must equal tokens that
    /// actually arrive. A market contract (curve) as voter is taxed 1%
    /// on transfer in, so crediting the gross amount would overstate
    /// the tally and the withdrawable lock; the vote must revert whole.
    function test_taxedMarketVoterCannotOvercredit() public {
        uint256 id = takeover.propose(address(token), community);
        vm.prank(address(curve));
        token.approve(address(takeover), 10_000 ether);
        vm.prank(address(curve));
        vm.expectRevert(RevenueTakeover.TransferFailed.selector);
        takeover.vote(id, true, 10_000 ether);
        assertEq(takeover.lockedOf(id, address(curve)), 0);
        (,,,,,, uint256 forVotes, uint256 againstVotes,) = takeover.proposals(id);
        assertEq(forVotes, 0);
        assertEq(againstVotes, 0);
        assertEq(token.balanceOf(address(takeover)), 0);
    }

    /// @dev Pass 4 boundaries: execution at the exact end of the
    /// execution window succeeds, and executing with zero accrued tax
    /// (nothing to flush) still redirects the beneficiary.
    function test_executeAtWindowEndWithZeroAccrued() public {
        distributor.distribute(); // clear tax accrued during setUp funding
        assertEq(token.balanceOf(address(distributor)), 0);
        uint256 id = _proposeAndPass();
        vm.warp(T0 + 3 days + 48 hours + 14 days); // exact window end
        assertTrue(uint256(takeover.status(id)) == uint256(RevenueTakeover.Status.Executable));
        takeover.execute(id);
        assertEq(distributor.creatorBeneficiary(), community);
        assertEq(token.balanceOf(community), 0);
    }
}
