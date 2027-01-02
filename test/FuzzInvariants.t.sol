// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {BondingCurve} from "../src/BondingCurve.sol";
import {TaxToken} from "../src/TaxToken.sol";
import {TaxDistributor, ITaxTokenView} from "../src/TaxDistributor.sol";
import {RevenueTakeover} from "../src/RevenueTakeover.sol";

/// @notice Security review pass 49: fuzz / invariant coverage for the
/// market contracts, at the production parameters CC fixed (virtual
/// reserve 5 BNB, graduation 16 BNB, 85% of supply for sale, 1% buy /
/// 1% sell tax, 70/30 creator/platform split, 35%-of-supply takeover
/// bar). The unit suites pin examples; these tests pin the accounting
/// identities over randomized trade / vote sequences and amounts.

/// @dev Stand-ins that only need code at the address.
contract Pass49Mock {}

uint256 constant P49_SUPPLY = 1_000_000_000 ether;
uint256 constant P49_FOR_SALE = 850_000_000 ether; // 85% of supply
uint256 constant P49_VIRTUAL = 5 ether;
uint256 constant P49_THRESHOLD = 16 ether;

/// @dev Helper so curve initialization can prank the mock factory.
contract Pass49Deployer is Test {
    function deployCurve(address taxRecipient)
        external
        returns (BondingCurve curve, TaxToken token, Pass49Mock factory)
    {
        factory = new Pass49Mock();
        Pass49Mock pancakeFactory = new Pass49Mock();
        Pass49Mock wbnb = new Pass49Mock();
        curve = new BondingCurve(address(factory), P49_VIRTUAL, P49_FOR_SALE, P49_THRESHOLD);
        token = new TaxToken(
            "Quantum Cat", "QCAT", P49_SUPPLY, address(0xC0FFEE), address(curve), address(factory), taxRecipient
        );
        vm.prank(address(factory));
        curve.initialize(token, address(pancakeFactory), address(wbnb), address(0xdead));
    }
}

/// @notice Randomized buy/sell handler for the curve invariant campaign.
/// Ghost accounting mirrors the curve's state-tracked BNB and token
/// reserves from observed balance deltas only.
contract Pass49CurveHandler is Test {
    BondingCurve public curve;
    TaxToken public token;
    address[] public actors;
    uint256 public ghostBnbIn; // effective BNB kept by the curve
    uint256 public ghostBnbOut; // BNB paid out on sells
    uint256 public ghostTokenOut; // gross tokens leaving the curve
    uint256 public ghostTokenIn; // net tokens arriving on sells

    constructor(BondingCurve curve_, TaxToken token_, address[] memory actors_) {
        curve = curve_;
        token = token_;
        actors = actors_;
    }

    function buy(uint256 actorSeed, uint256 amount) external {
        address actor = actors[actorSeed % actors.length];
        amount = bound(amount, 1, 20 ether);
        uint256 bnbBefore = actor.balance;
        uint256 curveTokensBefore = token.balanceOf(address(curve));
        vm.prank(actor);
        try curve.buy{value: amount}(0) {
            ghostBnbIn += bnbBefore - actor.balance;
            ghostTokenOut += curveTokensBefore - token.balanceOf(address(curve));
        } catch {}
    }

    function sell(uint256 actorSeed, uint256 amount) external {
        address actor = actors[actorSeed % actors.length];
        uint256 held = token.balanceOf(actor);
        if (held == 0) return;
        amount = bound(amount, 1, held);
        uint256 bnbBefore = actor.balance;
        uint256 curveTokensBefore = token.balanceOf(address(curve));
        vm.prank(actor);
        try curve.sell(amount, 0) {
            ghostBnbOut += actor.balance - bnbBefore;
            ghostTokenIn += token.balanceOf(address(curve)) - curveTokensBefore;
        } catch {}
    }
}

contract BondingCurveInvariantTest is StdInvariant, Test {
    BondingCurve internal curve;
    TaxToken internal token;
    Pass49CurveHandler internal handler;
    address internal taxRecipient = address(0x7A7);
    address[] internal actors;

    function setUp() public {
        Pass49Deployer deployer = new Pass49Deployer();
        (curve, token,) = deployer.deployCurve(taxRecipient);
        actors.push(address(0xA11CE));
        actors.push(address(0xB0B));
        actors.push(address(0xCA401));
        for (uint256 i = 0; i < actors.length; i++) {
            vm.deal(actors[i], 1_000 ether);
            vm.prank(actors[i]);
            token.approve(address(curve), type(uint256).max);
        }
        handler = new Pass49CurveHandler(curve, token, actors);
        bytes4[] memory selectors = new bytes4[](2);
        selectors[0] = Pass49CurveHandler.buy.selector;
        selectors[1] = Pass49CurveHandler.sell.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
        targetContract(address(handler));
    }

    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 64
    function invariant_curveAccounting() public view {
        // LP reserve is never sold on the curve.
        assertEq(token.balanceOf(address(curve)), curve.lpTokenReserve() + curve.reserveToken());
        assertEq(curve.lpTokenReserve(), P49_SUPPLY - P49_FOR_SALE);
        assertGt(curve.reserveToken(), 0);
        assertLe(curve.reserveToken(), P49_FOR_SALE);
        // State-tracked real BNB is the only BNB the curve can spend,
        // and it matches both the ghost ledger and the actual balance
        // (no forced BNB in this campaign).
        assertEq(curve.reserveBnb(), P49_VIRTUAL + curve.realBnb());
        assertLe(curve.realBnb(), P49_THRESHOLD);
        assertEq(address(curve).balance, curve.realBnb());
        assertGe(handler.ghostBnbIn(), handler.ghostBnbOut());
        assertEq(handler.ghostBnbIn() - handler.ghostBnbOut(), curve.realBnb());
        assertEq(P49_FOR_SALE + handler.ghostTokenIn(), curve.reserveToken() + handler.ghostTokenOut());
        if (curve.graduated()) assertEq(curve.realBnb(), P49_THRESHOLD);
        // Constant product never decreases: floor rounding and the sell
        // payout cap both leave value in the curve, never extract it.
        assertGe(curve.reserveBnb() * curve.reserveToken(), P49_VIRTUAL * P49_FOR_SALE);
    }

    /// forge-config: default.invariant.runs = 64
    /// forge-config: default.invariant.depth = 64
    function invariant_supplyConserved() public view {
        uint256 sum = token.balanceOf(address(curve)) + token.balanceOf(taxRecipient);
        for (uint256 i = 0; i < actors.length; i++) {
            sum += token.balanceOf(actors[i]);
        }
        assertEq(sum, P49_SUPPLY);
    }
}

contract BondingCurveFuzzTest is Test {
    BondingCurve internal curve;
    TaxToken internal token;
    address internal taxRecipient = address(0x7A7);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);

    function setUp() public {
        Pass49Deployer deployer = new Pass49Deployer();
        (curve, token,) = deployer.deployCurve(taxRecipient);
        vm.deal(alice, 1_000 ether);
        vm.deal(bob, 1_000 ether);
        vm.prank(alice);
        token.approve(address(curve), type(uint256).max);
        vm.prank(bob);
        token.approve(address(curve), type(uint256).max);
    }

    function _assertInvariant() internal view {
        assertEq(token.balanceOf(address(curve)), curve.lpTokenReserve() + curve.reserveToken());
        assertEq(curve.reserveBnb(), P49_VIRTUAL + curve.realBnb());
    }

    /// Quote == execution for any buy size, including graduation
    /// overshoot: tax is exactly floor(gross / 100), the refund is
    /// exactly the overshoot, and realBnb lands on the threshold.
    function testFuzz_buyQuoteExecutionAndTax(uint256 bnbIn) public {
        bnbIn = bound(bnbIn, 1, 32 ether);
        vm.prank(alice);
        (uint256 effectiveIn, uint256 grossOut, uint256 netOut, uint256 refund) = curve.quoteBuy(bnbIn);
        assertEq(effectiveIn + refund, bnbIn);
        assertEq(netOut, grossOut - grossOut / 100);
        assertLt(grossOut, P49_FOR_SALE);

        uint256 bnbBefore = alice.balance;
        vm.prank(alice);
        uint256 received = curve.buy{value: bnbIn}(netOut);
        assertEq(received, netOut);
        assertEq(token.balanceOf(alice), netOut);
        assertEq(token.balanceOf(taxRecipient), grossOut / 100);
        assertEq(alice.balance, bnbBefore - effectiveIn);
        assertEq(curve.realBnb(), effectiveIn);
        if (bnbIn >= P49_THRESHOLD) {
            assertTrue(curve.graduated());
            assertEq(curve.realBnb(), P49_THRESHOLD);
        } else {
            assertFalse(curve.graduated());
        }
        _assertInvariant();
    }

    /// A buy followed by selling the whole position back can never
    /// profit, whatever the prior state: price impact, both 1% taxes
    /// and floor rounding all work against the round-tripper.
    function testFuzz_roundTripNeverProfits(uint256 firstIn, uint256 attackerIn) public {
        firstIn = bound(firstIn, 0, 10 ether);
        attackerIn = bound(attackerIn, 1, 5 ether);
        if (firstIn != 0) {
            vm.prank(alice);
            curve.buy{value: firstIn}(0);
        }
        vm.prank(bob);
        curve.buy{value: attackerIn}(0);
        uint256 held = token.balanceOf(bob);
        assertGt(held, 0);
        vm.prank(bob);
        (, uint256 quotedOut) = curve.quoteSell(held);
        if (quotedOut == 0) {
            // Dust position whose payout floors to zero: sell reverts
            // cleanly and the tokens stay with the seller.
            vm.prank(bob);
            vm.expectRevert(BondingCurve.ZeroAmount.selector);
            curve.sell(held, 0);
            assertEq(token.balanceOf(bob), held);
            return;
        }
        vm.prank(bob);
        uint256 payout = curve.sell(held, quotedOut);
        assertEq(payout, quotedOut);
        assertLe(payout, attackerIn);
        assertEq(token.balanceOf(bob), 0);
        _assertInvariant();
    }

    /// The graduating buy is partially filled to exactly the threshold
    /// and trading halts; the LP reserve is untouched throughout.
    function testFuzz_graduationPartialFill(uint256 preIn, uint256 overshoot) public {
        preIn = bound(preIn, 0, 15 ether);
        overshoot = bound(overshoot, 0, 20 ether);
        if (preIn != 0) {
            vm.prank(alice);
            curve.buy{value: preIn}(0);
        }
        uint256 remaining = P49_THRESHOLD - curve.realBnb();
        uint256 crossIn = remaining + overshoot;
        uint256 bnbBefore = bob.balance;
        vm.prank(bob);
        (uint256 effectiveIn,, uint256 netOut, uint256 refund) = curve.quoteBuy(crossIn);
        assertEq(effectiveIn, remaining);
        assertEq(refund, overshoot);
        vm.prank(bob);
        curve.buy{value: crossIn}(netOut);
        assertEq(bob.balance, bnbBefore - remaining);
        assertTrue(curve.graduated());
        assertEq(curve.realBnb(), P49_THRESHOLD);
        assertEq(curve.lpTokenReserve(), P49_SUPPLY - P49_FOR_SALE);
        _assertInvariant();

        vm.prank(alice);
        vm.expectRevert(BondingCurve.AlreadyGraduated.selector);
        curve.buy{value: 1 ether}(0);
        uint256 held = token.balanceOf(bob);
        vm.prank(bob);
        vm.expectRevert(BondingCurve.AlreadyGraduated.selector);
        curve.sell(held, 0);
    }

    /// Sell pricing is on the net (post-tax) amount with floor tax, and
    /// the realBnb payout cap never binds in reachable states: the
    /// uncapped constant-product payout is already below the BNB
    /// collected, because the 1% taxes and the virtual reserve keep
    /// aggregate sell value under aggregate buy value. The cap is
    /// defense in depth, not load-bearing.
    function testFuzz_sellTaxFloorAndCapNeverBinds(uint256 aIn, uint256 bIn, uint256 sellAmount) public {
        aIn = bound(aIn, 0.01 ether, 8 ether);
        bIn = bound(bIn, 0.01 ether, 7 ether);
        vm.prank(alice);
        curve.buy{value: aIn}(0);
        vm.prank(bob);
        curve.buy{value: bIn}(0);
        sellAmount = bound(sellAmount, 1, token.balanceOf(alice));

        uint256 reserveBnbBefore = curve.reserveBnb();
        uint256 reserveTokenBefore = curve.reserveToken();
        uint256 realBnbBefore = curve.realBnb();
        vm.prank(alice);
        (uint256 netIn, uint256 quotedOut) = curve.quoteSell(sellAmount);
        assertEq(netIn, sellAmount - sellAmount / 100);
        uint256 uncapped = reserveBnbBefore * netIn / (reserveTokenBefore + netIn);
        assertLe(uncapped, realBnbBefore);
        assertEq(quotedOut, uncapped);

        if (quotedOut == 0) return;
        uint256 bnbBefore = alice.balance;
        uint256 taxBefore = token.balanceOf(taxRecipient);
        vm.prank(alice);
        uint256 payout = curve.sell(sellAmount, quotedOut);
        assertEq(payout, quotedOut);
        assertEq(alice.balance, bnbBefore + payout);
        assertEq(token.balanceOf(taxRecipient), taxBefore + sellAmount / 100);
        assertEq(curve.reserveToken(), reserveTokenBefore + netIn);
        _assertInvariant();
    }

    /// quoteBuy never overflows and always splits the input into
    /// effective + refund, even for absurd inputs.
    function testFuzz_quoteBuyHugeInput(uint256 bnbIn) public {
        vm.prank(alice);
        (uint256 effectiveIn, uint256 grossOut, uint256 netOut, uint256 refund) = curve.quoteBuy(bnbIn);
        assertEq(effectiveIn, bnbIn < P49_THRESHOLD ? bnbIn : P49_THRESHOLD);
        assertEq(effectiveIn + refund, bnbIn);
        assertLt(grossOut, P49_FOR_SALE);
        assertEq(netOut, grossOut - grossOut / 100);
    }

    /// A direct token donation to the curve (sell-taxed on the way in)
    /// does not move pricing or realBnb accounting: reserves are
    /// state-tracked, so donated tokens sit above the LP + curve
    /// reserve invariant and stay locked; they cannot be sold back out
    /// or dilute sellers.
    function test_donationDoesNotMovePricing() public {
        vm.prank(alice);
        curve.buy{value: 1 ether}(0);
        vm.prank(bob);
        curve.buy{value: 1 ether}(0);
        uint256 aliceHeld = token.balanceOf(alice);
        vm.prank(alice);
        (, uint256 quotedBefore) = curve.quoteSell(aliceHeld);
        uint256 realBefore = curve.realBnb();
        uint256 reserveTokenBefore = curve.reserveToken();

        uint256 donation = token.balanceOf(bob);
        vm.prank(bob);
        token.transfer(address(curve), donation);
        uint256 donatedNet = donation - donation / 100;

        assertEq(curve.realBnb(), realBefore);
        assertEq(curve.reserveToken(), reserveTokenBefore);
        assertEq(token.balanceOf(address(curve)), curve.lpTokenReserve() + curve.reserveToken() + donatedNet);
        vm.prank(alice);
        (, uint256 quotedAfter) = curve.quoteSell(aliceHeld);
        assertEq(quotedAfter, quotedBefore);
    }
}

contract RevenueTakeoverFuzzTest is Test {
    uint256 internal constant T0 = 1_800_000_000;
    uint256 internal constant SUPPLY = 1_000_000 ether; // 35% = 350_000 ether

    Pass49Mock internal curveMock;
    Pass49Mock internal factoryMock;
    RevenueTakeover internal takeover;
    TaxDistributor internal distributor;
    TaxToken internal token;

    address internal creator = address(0xC0FFEE);
    address internal platform = address(0xB1A7F0);
    address internal community = address(0xC044);
    address internal carol = address(0xCA401);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);

    /// @dev Full takeover wiring for an arbitrary supply, mirroring the
    /// unit suite's mocks. Returns the takeover + token; the distributor
    /// is reachable through the factory mock only in the default setup.
    function _deploy(uint256 supply)
        internal
        returns (RevenueTakeover takeover_, TaxToken token_, TaxDistributor distributor_)
    {
        Pass49Mock curve_ = new Pass49Mock();
        // Factory mock needs the registry views; use a dedicated mock.
        Pass49FactoryMock factory_ = new Pass49FactoryMock();
        takeover_ = new RevenueTakeover();
        distributor_ = new TaxDistributor(address(factory_), creator, platform, 7_000, address(takeover_));
        token_ = new TaxToken(
            "Quantum Cat", "QCAT", supply, creator, address(curve_), address(factory_), address(distributor_)
        );
        vm.prank(address(factory_));
        distributor_.initialize(ITaxTokenView(address(token_)));
        factory_.set(address(token_), address(distributor_));
        factory_.setTakeover(address(takeover_));
        Pass49LaunchpadMock launchpad_ = new Pass49LaunchpadMock();
        Pass49PermitMock permit_ = new Pass49PermitMock();
        Pass49Mock verifier_ = new Pass49Mock();
        permit_.setVerifier(address(verifier_));
        launchpad_.setPermit(address(permit_));
        factory_.setLaunchpad(address(launchpad_));
        takeover_.setFactory(address(factory_));
        // Stash the curve mock so setUp can fund holders.
        curveMock = curve_;
    }

    function setUp() public {
        vm.warp(T0);
        (takeover, token, distributor) = _deploy(SUPPLY);
        // Fund holders from the curve (1% buy tax): alice 396k, bob 198k,
        // distributor accrues 6k ether of tax.
        vm.prank(address(curveMock));
        token.transfer(alice, 400_000 ether);
        vm.prank(address(curveMock));
        token.transfer(bob, 200_000 ether);
    }

    function _vote(address voter, uint256 id, bool support, uint256 amount) internal {
        vm.prank(voter);
        token.approve(address(takeover), amount);
        vm.prank(voter);
        takeover.vote(id, support, amount);
    }

    /// The pass bar is exactly FOR >= ceil(35% of supply) AND
    /// FOR >= 2 * AGAINST over the whole vote space, locked weight is
    /// conserved in the contract, and withdrawal returns it exactly.
    function testFuzz_passedBarReference(uint256 forAmt, uint256 againstAmt) public {
        forAmt = bound(forAmt, 0, token.balanceOf(alice));
        againstAmt = bound(againstAmt, 0, token.balanceOf(bob));
        uint256 id = takeover.propose(address(token), community);
        assertEq(takeover.forVotesNeeded(id), 350_000 ether);
        if (forAmt != 0) _vote(alice, id, true, forAmt);
        if (againstAmt != 0) _vote(bob, id, false, againstAmt);
        assertEq(token.balanceOf(address(takeover)), forAmt + againstAmt);
        assertEq(takeover.lockedOf(id, alice), forAmt);
        assertEq(takeover.lockedOf(id, bob), againstAmt);

        vm.warp(T0 + 3 days);
        bool expected = forAmt >= 350_000 ether && forAmt >= 2 * againstAmt;
        assertEq(takeover.passed(id), expected);

        uint256 aliceBefore = token.balanceOf(alice);
        uint256 bobBefore = token.balanceOf(bob);
        if (forAmt != 0) {
            vm.prank(alice);
            assertEq(takeover.withdraw(id), forAmt);
        }
        if (againstAmt != 0) {
            vm.prank(bob);
            assertEq(takeover.withdraw(id), againstAmt);
        }
        assertEq(token.balanceOf(alice), aliceBefore + forAmt);
        assertEq(token.balanceOf(bob), bobBefore + againstAmt);
        assertEq(token.balanceOf(address(takeover)), 0);
    }

    /// forVotesNeeded is the exact ceiling of 35% for any supply,
    /// including supplies not divisible by the BPS denominator.
    function testFuzz_forVotesNeededCeil(uint256 supply) public {
        supply = bound(supply, 2, 1e24);
        (RevenueTakeover takeover_, TaxToken token_,) = _deploy(supply);
        uint256 id = takeover_.propose(address(token_), community);
        uint256 needed = takeover_.forVotesNeeded(id);
        // Independent reference: smallest n with n * 10_000 >= supply * 3_500.
        assertGe(needed * 10_000, supply * 3_500);
        assertLt((needed - 1) * 10_000, supply * 3_500);
    }

    /// Execution window and cooldown boundaries over the whole
    /// pass/fail and delay space: no execution before the 48h timelock
    /// or after the 14-day window, the accrued tax flushes under the
    /// old beneficiary, and the next proposal opens exactly at the
    /// cooldown end (7 days after voting end, or after a late
    /// execution if that is later).
    function testFuzz_executeWindowAndCooldown(uint256 forAmt, uint256 againstAmt, uint256 execDelay) public {
        forAmt = bound(forAmt, 0, token.balanceOf(alice));
        againstAmt = bound(againstAmt, 0, token.balanceOf(bob));
        execDelay = bound(execDelay, 0, 14 days);
        uint256 id = takeover.propose(address(token), community);
        if (forAmt != 0) _vote(alice, id, true, forAmt);
        if (againstAmt != 0) _vote(bob, id, false, againstAmt);
        uint256 votingEnd = T0 + 3 days;
        uint256 executeAfter = votingEnd + 48 hours;
        bool expectedPassed = forAmt >= 350_000 ether && forAmt >= 2 * againstAmt;
        assertEq(takeover.nextProposalAt(address(token)), votingEnd + 7 days);

        if (expectedPassed) {
            vm.warp(executeAfter - 1);
            vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.TimelockActive.selector, executeAfter));
            takeover.execute(id);

            uint256 execTime = executeAfter + execDelay;
            vm.warp(execTime);
            takeover.execute(id);
            assertEq(distributor.creatorBeneficiary(), community);
            // Accrued 6k ether tax flushed under the old split first.
            assertEq(token.balanceOf(creator), 4_200 ether);
            assertEq(token.balanceOf(platform), 1_800 ether);
            assertEq(token.balanceOf(community), 0);
            assertEq(takeover.nextProposalAt(address(token)), execTime + 7 days);

            vm.warp(execTime + 7 days - 1);
            vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.CooldownActive.selector, execTime + 7 days));
            takeover.propose(address(token), carol);
            vm.warp(execTime + 7 days);
            takeover.propose(address(token), carol);
        } else {
            vm.warp(executeAfter);
            vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.ProposalNotPassed.selector, id));
            takeover.execute(id);
            assertEq(distributor.creatorBeneficiary(), creator);

            vm.warp(votingEnd + 7 days - 1);
            vm.expectRevert(abi.encodeWithSelector(RevenueTakeover.CooldownActive.selector, votingEnd + 7 days));
            takeover.propose(address(token), carol);
            vm.warp(votingEnd + 7 days);
            takeover.propose(address(token), carol);
        }
    }
}

/// @dev Registry / launchpad / permit mocks for the takeover fuzz suite.
contract Pass49FactoryMock {
    mapping(address token => address distributor) public distributorOf;
    address public takeover;
    address public launchpad;
    address public pancakeFactory;
    address public wbnb;
    address public lpRecipient;
    address public distributorDeployer;
    address public launchDeployer;

    function set(address token_, address distributor_) external {
        distributorOf[token_] = distributor_;
    }

    function setTakeover(address takeover_) external {
        takeover = takeover_;
    }

    function setLaunchpad(address launchpad_) external {
        launchpad = launchpad_;
    }
}

contract Pass49LaunchpadMock {
    address public permitContract;

    function setPermit(address permit_) external {
        permitContract = permit_;
    }
}

contract Pass49PermitMock {
    address public verifier;

    function setVerifier(address verifier_) external {
        verifier = verifier_;
    }
}

contract TaxFuzzTest is Test {
    Pass49Mock internal curveMock;
    Pass49Mock internal factoryMock;
    Pass49Mock internal pairMock;
    Pass49Mock internal takeoverMock;
    TaxToken internal token;

    address internal creator = address(0xC0FFEE);
    address internal platform = address(0xB1A7F0);
    address internal taxRecipient = address(0x7A7);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);

    function setUp() public {
        curveMock = new Pass49Mock();
        factoryMock = new Pass49Mock();
        pairMock = new Pass49Mock();
        takeoverMock = new Pass49Mock();
        token = new TaxToken(
            "Quantum Cat", "QCAT", P49_SUPPLY, creator, address(curveMock), address(factoryMock), taxRecipient
        );
        vm.prank(address(factoryMock));
        token.setPair(address(pairMock));
        // Pass 59: enablePairTrading is curve-only.
        vm.prank(address(curveMock));
        token.enablePairTrading();
    }

    /// taxFor classification over every counterparty class: only
    /// market -> wallet (buy) and wallet -> market (sell) pay, exactly
    /// floor(amount / 100); seeding, tax-recipient and wallet/market
    /// internal movements are exempt.
    function testFuzz_taxForClassification(uint256 amount, uint8 kind) public view {
        amount = bound(amount, 0, P49_SUPPLY);
        address from;
        address to;
        uint256 expectedTax;
        bool expectedBuy;
        uint256 k = kind % 10;
        if (k == 0) {
            (from, to, expectedTax, expectedBuy) = (address(curveMock), alice, amount / 100, true);
        } else if (k == 1) {
            (from, to, expectedTax, expectedBuy) = (alice, address(curveMock), amount / 100, false);
        } else if (k == 2) {
            (from, to, expectedTax, expectedBuy) = (alice, bob, 0, false);
        } else if (k == 3) {
            (from, to, expectedTax, expectedBuy) = (address(curveMock), address(pairMock), 0, false);
        } else if (k == 4) {
            (from, to, expectedTax, expectedBuy) = (address(pairMock), alice, amount / 100, true);
        } else if (k == 5) {
            (from, to, expectedTax, expectedBuy) = (alice, address(pairMock), amount / 100, false);
        } else if (k == 6) {
            (from, to, expectedTax, expectedBuy) = (taxRecipient, alice, 0, false);
        } else if (k == 7) {
            (from, to, expectedTax, expectedBuy) = (alice, taxRecipient, 0, false);
        } else if (k == 8) {
            (from, to, expectedTax, expectedBuy) = (address(pairMock), address(curveMock), 0, false);
        } else {
            (from, to, expectedTax, expectedBuy) = (address(curveMock), taxRecipient, 0, false);
        }
        (uint256 tax, bool isBuy) = token.taxFor(from, to, amount);
        assertEq(tax, expectedTax);
        assertEq(isBuy, expectedBuy);
    }

    /// The overflow-safe BPS decomposition is exact even at the top of
    /// the uint256 range (quote paths can be fed absurd amounts).
    function test_taxForMaxAmount() public view {
        uint256 maxAmt = type(uint256).max;
        (uint256 buyTax,) = token.taxFor(address(curveMock), alice, maxAmt);
        (uint256 sellTax,) = token.taxFor(alice, address(curveMock), maxAmt);
        assertEq(buyTax, maxAmt / 100);
        assertEq(sellTax, maxAmt / 100);
    }

    /// Actual transfers conserve supply and move exactly amount - tax
    /// to the recipient and tax to the tax recipient.
    function testFuzz_transferConservation(uint256 amount, uint8 kind) public {
        vm.prank(address(curveMock));
        token.transfer(alice, 100_000 ether); // alice 99k, taxRecipient 1k
        uint256 k = kind % 3;
        if (k == 0) {
            // Buy: curve -> bob.
            amount = bound(amount, 1, token.balanceOf(address(curveMock)));
            uint256 taxBefore = token.balanceOf(taxRecipient);
            vm.prank(address(curveMock));
            token.transfer(bob, amount);
            assertEq(token.balanceOf(bob), amount - amount / 100);
            assertEq(token.balanceOf(taxRecipient), taxBefore + amount / 100);
        } else if (k == 1) {
            // Sell: alice -> curve.
            amount = bound(amount, 1, token.balanceOf(alice));
            uint256 curveBefore = token.balanceOf(address(curveMock));
            uint256 taxBefore = token.balanceOf(taxRecipient);
            vm.prank(alice);
            token.transfer(address(curveMock), amount);
            assertEq(token.balanceOf(address(curveMock)), curveBefore + amount - amount / 100);
            assertEq(token.balanceOf(taxRecipient), taxBefore + amount / 100);
        } else {
            // Wallet -> wallet: untaxed.
            amount = bound(amount, 1, token.balanceOf(alice));
            uint256 taxBefore = token.balanceOf(taxRecipient);
            vm.prank(alice);
            token.transfer(bob, amount);
            assertEq(token.balanceOf(bob), amount);
            assertEq(token.balanceOf(taxRecipient), taxBefore);
        }
        uint256 sum = token.balanceOf(address(curveMock)) + token.balanceOf(alice) + token.balanceOf(bob)
            + token.balanceOf(taxRecipient) + token.balanceOf(address(pairMock));
        assertEq(sum, P49_SUPPLY);
    }

    /// Distributor split over the whole balance / share space: creator
    /// share is floored, dust goes to the platform, the parts always
    /// sum to the balance, and payout is exact and one-shot.
    function testFuzz_distributeSplit(uint256 balanceAmt, uint256 creatorShareBps) public {
        balanceAmt = bound(balanceAmt, 0, 1e24);
        creatorShareBps = bound(creatorShareBps, 0, 10_000);
        TaxDistributor distributor_ =
            new TaxDistributor(address(factoryMock), creator, platform, creatorShareBps, address(takeoverMock));
        TaxToken token_ = new TaxToken(
            "Odd", "ODD", P49_SUPPLY, creator, address(curveMock), address(factoryMock), address(distributor_)
        );
        vm.prank(address(factoryMock));
        distributor_.initialize(ITaxTokenView(address(token_)));
        if (balanceAmt != 0) {
            // Curve -> tax recipient is exempt: exactly balanceAmt lands.
            vm.prank(address(curveMock));
            token_.transfer(address(distributor_), balanceAmt);
        }
        (uint256 balance, uint256 creatorAmount, uint256 platformAmount) = distributor_.pending();
        assertEq(balance, balanceAmt);
        assertEq(creatorAmount, balanceAmt * creatorShareBps / 10_000);
        assertEq(creatorAmount + platformAmount, balanceAmt);

        if (balanceAmt == 0) {
            vm.expectRevert(TaxDistributor.NothingToDistribute.selector);
            distributor_.distribute();
            return;
        }
        (uint256 paidCreator, uint256 paidPlatform) = distributor_.distribute();
        assertEq(paidCreator, creatorAmount);
        assertEq(paidPlatform, platformAmount);
        assertEq(token_.balanceOf(creator), creatorAmount);
        assertEq(token_.balanceOf(platform), platformAmount);
        assertEq(token_.balanceOf(address(distributor_)), 0);
        assertEq(distributor_.totalToCreator(), creatorAmount);
        assertEq(distributor_.totalToPlatform(), platformAmount);
        vm.expectRevert(TaxDistributor.NothingToDistribute.selector);
        distributor_.distribute();
    }
}
