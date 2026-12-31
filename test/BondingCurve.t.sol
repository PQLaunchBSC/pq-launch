// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {BondingCurve} from "../src/BondingCurve.sol";
import {TaxToken} from "../src/TaxToken.sol";

/// @dev Stand-in factory: only needs code at the address; tests prank it.
contract MockCurveFactory {}

/// @dev Stand-ins for graduation wiring; only need code at the address.
/// Real graduation behavior is covered in Graduation.t.sol.
contract MockPancakeFactory {}
contract MockWbnb {}

/// @dev Buyer/seller contract that tries to reenter the curve when it
/// receives BNB (sell payout / buy refund).
contract ReentrantTrader {
    BondingCurve public curve;
    TaxToken public token;
    bool public reentryBlocked;

    constructor(BondingCurve curve_, TaxToken token_) {
        curve = curve_;
        token = token_;
    }

    function buy() external payable {
        curve.buy{value: msg.value}(0);
    }

    function sellAll() external {
        uint256 bal = token.balanceOf(address(this));
        token.approve(address(curve), bal);
        curve.sell(bal, 0);
    }

    receive() external payable {
        try curve.buy{value: 0.1 ether}(0) {
            reentryBlocked = false;
        } catch {
            reentryBlocked = true;
        }
    }
}

contract BondingCurveTest is Test {
    uint256 internal constant SUPPLY = 1_000_000_000 ether;
    uint256 internal constant FOR_SALE = 800_000_000 ether;
    uint256 internal constant VIRTUAL_BNB = 10 ether;
    uint256 internal constant THRESHOLD = 20 ether;

    MockCurveFactory internal factory;
    MockPancakeFactory internal pancakeFactory;
    MockWbnb internal wbnb;
    address internal lpRecipient = address(0xdead);
    BondingCurve internal curve;
    TaxToken internal token;
    address internal creator = address(0xC0FFEE);
    address internal taxRecipient = address(0x7A7);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);

    function setUp() public {
        factory = new MockCurveFactory();
        pancakeFactory = new MockPancakeFactory();
        wbnb = new MockWbnb();
        curve = new BondingCurve(address(factory), VIRTUAL_BNB, FOR_SALE, THRESHOLD);
        token = new TaxToken(
            "Quantum Cat", "QCAT", SUPPLY, creator, address(curve), address(factory), taxRecipient
        );
        vm.prank(address(factory));
        curve.initialize(token, address(pancakeFactory), address(wbnb), lpRecipient);
        vm.deal(alice, 1_000 ether);
        vm.deal(bob, 1_000 ether);
    }

    function _assertInvariant() internal view {
        assertEq(token.balanceOf(address(curve)), curve.lpTokenReserve() + curve.reserveToken());
        assertEq(curve.lpTokenReserve(), SUPPLY - FOR_SALE);
    }

    function test_initializeWiring() public view {
        assertTrue(curve.initialized());
        assertFalse(curve.graduated());
        assertEq(address(curve.token()), address(token));
        assertEq(curve.reserveBnb(), VIRTUAL_BNB);
        assertEq(curve.reserveToken(), FOR_SALE);
        assertEq(curve.realBnb(), 0);
        _assertInvariant();
    }

    function test_buyMatchesQuoteAndTax() public {
        vm.prank(alice);
        (uint256 effectiveIn, uint256 grossOut, uint256 netOut, uint256 refund) =
            curve.quoteBuy(1 ether);
        assertEq(effectiveIn, 1 ether);
        assertEq(refund, 0);
        // 800M * 1 / (10 + 1) gross, 1% buy tax on top.
        assertEq(grossOut, FOR_SALE / 11);
        assertEq(netOut, grossOut - grossOut / 100);

        uint256 bnbBefore = alice.balance;
        vm.prank(alice);
        uint256 received = curve.buy{value: 1 ether}(netOut);
        assertEq(received, netOut);
        assertEq(token.balanceOf(alice), netOut);
        assertEq(token.balanceOf(taxRecipient), grossOut / 100);
        assertEq(alice.balance, bnbBefore - 1 ether);
        assertEq(curve.realBnb(), 1 ether);
        assertEq(curve.reserveBnb(), VIRTUAL_BNB + 1 ether);
        assertEq(curve.reserveToken(), FOR_SALE - grossOut);
        _assertInvariant();
    }

    function test_sellMatchesQuoteAndRoundTripLosesToTax() public {
        vm.prank(alice);
        curve.buy{value: 2 ether}(0);
        uint256 held = token.balanceOf(alice);

        vm.prank(alice);
        (uint256 netIn, uint256 bnbOut) = curve.quoteSell(held);
        assertEq(netIn, held - held / 100); // 1% sell tax
        assertTrue(bnbOut < 2 ether); // round trip pays both taxes + impact

        vm.prank(alice);
        token.approve(address(curve), held);
        uint256 bnbBefore = alice.balance;
        vm.prank(alice);
        uint256 paid = curve.sell(held, bnbOut);
        assertEq(paid, bnbOut);
        assertEq(alice.balance, bnbBefore + bnbOut);
        assertEq(token.balanceOf(alice), 0);
        assertEq(curve.realBnb(), 2 ether - bnbOut);
        _assertInvariant();
    }

    function test_priceMovesWithTrades() public {
        vm.prank(alice);
        (,, uint256 firstNet,) = curve.quoteBuy(1 ether);
        vm.prank(alice);
        curve.buy{value: 1 ether}(0);
        vm.prank(bob);
        (,, uint256 secondNet,) = curve.quoteBuy(1 ether);
        assertTrue(secondNet < firstNet);
        _assertInvariant();
    }

    function test_graduationCapsBuyRefundsAndHalts() public {
        vm.prank(alice);
        curve.buy{value: 19 ether}(0);
        assertFalse(curve.graduated());

        // Only 1 BNB is needed to graduate; the other 4 are refunded.
        uint256 bnbBefore = bob.balance;
        vm.prank(bob);
        curve.buy{value: 5 ether}(0);
        assertEq(bob.balance, bnbBefore - 1 ether);
        assertTrue(curve.graduated());
        assertEq(curve.realBnb(), THRESHOLD);
        assertEq(address(curve).balance, THRESHOLD);
        _assertInvariant();

        vm.expectRevert(BondingCurve.AlreadyGraduated.selector);
        vm.prank(alice);
        curve.buy{value: 1 ether}(0);

        uint256 held = token.balanceOf(alice);
        vm.prank(alice);
        token.approve(address(curve), held);
        vm.expectRevert(BondingCurve.AlreadyGraduated.selector);
        vm.prank(alice);
        curve.sell(held, 0);
    }

    function test_slippageAndZeroReverts() public {
        vm.expectRevert(BondingCurve.ZeroAmount.selector);
        vm.prank(alice);
        curve.buy{value: 0}(0);

        vm.prank(alice);
        (,, uint256 netOut,) = curve.quoteBuy(1 ether);
        vm.expectRevert(
            abi.encodeWithSelector(BondingCurve.Slippage.selector, netOut, netOut + 1)
        );
        vm.prank(alice);
        curve.buy{value: 1 ether}(netOut + 1);

        vm.prank(alice);
        curve.buy{value: 1 ether}(0);
        uint256 held = token.balanceOf(alice);
        vm.prank(alice);
        token.approve(address(curve), held);
        vm.prank(alice);
        (, uint256 bnbOut) = curve.quoteSell(held);
        vm.expectRevert(
            abi.encodeWithSelector(BondingCurve.Slippage.selector, bnbOut, bnbOut + 1)
        );
        vm.prank(alice);
        curve.sell(held, bnbOut + 1);
        // Failed sell changed nothing.
        assertEq(token.balanceOf(alice), held);
        assertEq(curve.realBnb(), 1 ether);
    }

    function test_sellWithoutAllowanceReverts() public {
        vm.prank(alice);
        curve.buy{value: 1 ether}(0);
        uint256 held = token.balanceOf(alice);
        vm.expectRevert(
            abi.encodeWithSelector(TaxToken.InsufficientAllowance.selector, address(curve), 0, held)
        );
        vm.prank(alice);
        curve.sell(held, 0);
        assertEq(curve.realBnb(), 1 ether);
        _assertInvariant();
    }

    function test_forcedBnbDoesNotCount() public {
        vm.prank(alice);
        curve.buy{value: 1 ether}(0);
        vm.deal(address(curve), 500 ether); // simulates forced BNB
        assertEq(curve.realBnb(), 1 ether);
        assertFalse(curve.graduated());
        uint256 held = token.balanceOf(alice);
        vm.prank(alice);
        token.approve(address(curve), held);
        vm.prank(alice);
        uint256 paid = curve.sell(held, 0);
        assertTrue(paid <= 1 ether);
        assertEq(curve.realBnb(), 1 ether - paid);
    }

    function test_reentrancyBlockedOnSellPayout() public {
        ReentrantTrader trader = new ReentrantTrader(curve, token);
        vm.deal(address(trader), 2 ether);
        trader.buy{value: 1 ether}();
        trader.sellAll();
        assertTrue(trader.reentryBlocked());
        _assertInvariant();
    }

    function test_uninitializedCurveRejectsTrades() public {
        BondingCurve fresh = new BondingCurve(address(factory), VIRTUAL_BNB, FOR_SALE, THRESHOLD);
        vm.expectRevert(BondingCurve.NotInitialized.selector);
        vm.prank(alice);
        fresh.buy{value: 1 ether}(0);
        vm.expectRevert(BondingCurve.NotInitialized.selector);
        fresh.quoteSell(1 ether);
    }

    function test_initializeValidation() public {
        BondingCurve fresh = new BondingCurve(address(factory), VIRTUAL_BNB, FOR_SALE, THRESHOLD);
        TaxToken freshToken = new TaxToken(
            "Quantum Cat", "QCAT", SUPPLY, creator, address(fresh), address(factory), taxRecipient
        );

        vm.expectRevert(abi.encodeWithSelector(BondingCurve.NotFactory.selector, alice));
        vm.prank(alice);
        fresh.initialize(freshToken, address(pancakeFactory), address(wbnb), lpRecipient);

        // Token wired to a different curve is rejected.
        vm.expectRevert(BondingCurve.TokenMismatch.selector);
        vm.prank(address(factory));
        fresh.initialize(token, address(pancakeFactory), address(wbnb), lpRecipient);

        vm.prank(address(factory));
        fresh.initialize(freshToken, address(pancakeFactory), address(wbnb), lpRecipient);
        vm.expectRevert(BondingCurve.AlreadyInitialized.selector);
        vm.prank(address(factory));
        fresh.initialize(freshToken, address(pancakeFactory), address(wbnb), lpRecipient);
    }

    function test_constructorValidation() public {
        vm.expectRevert(BondingCurve.ZeroAddress.selector);
        new BondingCurve(address(0), VIRTUAL_BNB, FOR_SALE, THRESHOLD);
        vm.expectRevert(abi.encodeWithSelector(BondingCurve.NotContract.selector, alice));
        new BondingCurve(alice, VIRTUAL_BNB, FOR_SALE, THRESHOLD);
        vm.expectRevert(BondingCurve.InvalidParams.selector);
        new BondingCurve(address(factory), 0, FOR_SALE, THRESHOLD);
        vm.expectRevert(BondingCurve.InvalidParams.selector);
        new BondingCurve(address(factory), VIRTUAL_BNB, 0, THRESHOLD);
        vm.expectRevert(BondingCurve.InvalidParams.selector);
        new BondingCurve(address(factory), VIRTUAL_BNB, FOR_SALE, 0);
        vm.expectRevert(BondingCurve.InvalidParams.selector);
        new BondingCurve(address(factory), 1_000_001 ether, FOR_SALE, THRESHOLD);
    }

    /// Review pass 5: lpRecipient colliding with the curve/token would
    /// lock graduation LP + skimmed donations forever; reject at wiring.
    function test_initializeRejectsCollidingLpRecipient() public {
        BondingCurve fresh = new BondingCurve(address(factory), VIRTUAL_BNB, FOR_SALE, THRESHOLD);
        TaxToken freshToken = new TaxToken(
            "Quantum Cat", "QCAT", SUPPLY, creator, address(fresh), address(factory), taxRecipient
        );
        vm.startPrank(address(factory));
        vm.expectRevert(BondingCurve.InvalidParams.selector);
        fresh.initialize(freshToken, address(pancakeFactory), address(wbnb), address(fresh));
        vm.expectRevert(BondingCurve.InvalidParams.selector);
        fresh.initialize(freshToken, address(pancakeFactory), address(wbnb), address(freshToken));
        // Rejections leave the curve wireable with a sane recipient.
        fresh.initialize(freshToken, address(pancakeFactory), address(wbnb), lpRecipient);
        vm.stopPrank();
        assertTrue(fresh.initialized());
    }

    /// Review pass 5: the tax recipient selling collected tax back to the
    /// curve is tax-exempt (netIn == grossIn), is priced like any sell,
    /// and keeps the reserve invariant; it can only ever extract BNB the
    /// curve actually holds (realBnb cap is a backstop — with production
    /// params netIn/reserveToken stays below realBnb/virtualBnb, so the
    /// cap does not bind for any reachable holder balance).
    function test_taxRecipientSellExemptAndInvariant() public {
        vm.prank(alice);
        curve.buy{value: 10 ether}(0);
        uint256 taxBal = token.balanceOf(taxRecipient);
        assertGt(taxBal, 0);

        vm.prank(taxRecipient);
        (uint256 netIn, uint256 quotedOut) = curve.quoteSell(taxBal);
        assertEq(netIn, taxBal); // exempt: no second tax on collected tax
        assertLe(quotedOut, curve.realBnb());

        vm.startPrank(taxRecipient);
        token.approve(address(curve), taxBal);
        uint256 bnbOut = curve.sell(taxBal, quotedOut);
        vm.stopPrank();
        assertEq(bnbOut, quotedOut);
        assertEq(token.balanceOf(taxRecipient), 0);
        _assertInvariant();
    }

    /// Review pass 7: quoting a sell larger than total supply is
    /// meaningless (no holder can own it) and an absurd grossIn would
    /// overflow the reserve product and panic; it must fail cleanly.
    /// Exactly total supply still quotes (capped by realBnb).
    function test_quoteSellRejectsAboveSupply() public {
        vm.prank(alice);
        curve.buy{value: 1 ether}(0);
        vm.expectRevert(BondingCurve.InvalidParams.selector);
        curve.quoteSell(SUPPLY + 1);
        vm.expectRevert(BondingCurve.InvalidParams.selector);
        curve.quoteSell(type(uint256).max);
        vm.expectRevert(BondingCurve.InvalidParams.selector);
        curve.sell(type(uint256).max, 0);
        (, uint256 bnbOut) = curve.quoteSell(SUPPLY);
        assertLe(bnbOut, curve.realBnb());
    }

    // Pass 38: a token with a pre-registered pair cannot initialize —
    // seedPool would revert forever at graduation.
    function test_initializeRejectsPresetPair() public {
        BondingCurve freshCurve = new BondingCurve(address(factory), VIRTUAL_BNB, FOR_SALE, THRESHOLD);
        TaxToken freshToken = new TaxToken(
            "Quantum Cat", "QCAT", SUPPLY, creator, address(freshCurve), address(factory), taxRecipient
        );
        vm.prank(address(factory));
        freshToken.setPair(address(wbnb));
        vm.prank(address(factory));
        vm.expectRevert(BondingCurve.TokenMismatch.selector);
        freshCurve.initialize(freshToken, address(pancakeFactory), address(wbnb), lpRecipient);
        assertFalse(freshCurve.initialized());
    }
}
