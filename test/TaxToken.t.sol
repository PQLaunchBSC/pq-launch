// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {TaxToken} from "../src/TaxToken.sol";

/// @dev Stand-in for the bonding curve / factory / AMM pair: only needs
/// code at the address; tests prank it to move tokens.
contract MockMarket {}

contract TaxTokenTest is Test {
    uint256 internal constant SUPPLY = 1_000_000_000 ether; // 1e9 tokens, Flap-style

    MockMarket internal curve;
    MockMarket internal factory;
    MockMarket internal pair;
    address internal creator = address(0xC0FFEE);
    address internal taxRecipient = address(0x7A7);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);
    TaxToken internal token;

    function setUp() public {
        curve = new MockMarket();
        factory = new MockMarket();
        pair = new MockMarket();
        token = new TaxToken(
            "Quantum Cat", "QCAT", SUPPLY, creator, address(curve), address(factory), taxRecipient
        );
    }

    function _buy(address buyer, uint256 amount) internal {
        vm.prank(address(curve));
        token.transfer(buyer, amount);
    }

    function test_supplyMintedToCurve() public view {
        assertEq(token.totalSupply(), SUPPLY);
        assertEq(token.balanceOf(address(curve)), SUPPLY);
        assertEq(token.decimals(), 18);
        assertEq(token.BUY_TAX_BPS(), 100);
        assertEq(token.SELL_TAX_BPS(), 100);
        assertEq(token.pair(), address(0));
    }

    function test_buyFromCurveTaxedOnePercent() public {
        _buy(alice, 10_000 ether);
        assertEq(token.balanceOf(alice), 9_900 ether);
        assertEq(token.balanceOf(taxRecipient), 100 ether);
        assertEq(token.balanceOf(address(curve)), SUPPLY - 10_000 ether);
    }

    function test_sellToCurveTaxedOnePercent() public {
        _buy(alice, 10_000 ether); // alice: 9_900, taxRecipient: 100
        vm.prank(alice);
        token.transfer(address(curve), 9_900 ether);
        assertEq(token.balanceOf(alice), 0);
        assertEq(token.balanceOf(address(curve)), SUPPLY - 10_000 ether + 9_801 ether);
        assertEq(token.balanceOf(taxRecipient), 100 ether + 99 ether);
    }

    function test_walletToWalletUntaxed() public {
        _buy(alice, 10_000 ether);
        vm.prank(alice);
        token.transfer(bob, 1_000 ether);
        assertEq(token.balanceOf(bob), 1_000 ether);
        assertEq(token.balanceOf(taxRecipient), 100 ether); // unchanged
    }

    function test_taxRecipientTransfersExempt() public {
        _buy(alice, 10_000 ether); // taxRecipient: 100
        vm.prank(taxRecipient);
        token.transfer(bob, 100 ether);
        assertEq(token.balanceOf(bob), 100 ether);
        // Selling into the curve from the tax recipient is exempt too.
        vm.prank(bob);
        token.transfer(taxRecipient, 100 ether);
        vm.prank(taxRecipient);
        token.transfer(address(curve), 100 ether);
        assertEq(token.balanceOf(taxRecipient), 0);
    }

    function test_pairTradesTaxedAndSeedingExempt() public {
        vm.prank(address(factory));
        token.setPair(address(pair));

        // Graduation seeding curve -> pair: exact amount, no tax. This is
        // the one pair transfer allowed while pair trading is locked.
        vm.prank(address(curve));
        token.transfer(address(pair), 100_000 ether);
        assertEq(token.balanceOf(address(pair)), 100_000 ether);
        assertEq(token.balanceOf(taxRecipient), 0);

        // Seeding done: the curve opens pair trading (seedPool's last step).
        vm.prank(address(curve));
        token.enablePairTrading();
        assertTrue(token.pairTradingEnabled());

        // Buy from pair: 1% tax.
        vm.prank(address(pair));
        token.transfer(alice, 10_000 ether);
        assertEq(token.balanceOf(alice), 9_900 ether);
        assertEq(token.balanceOf(taxRecipient), 100 ether);

        // Sell to pair: 1% tax.
        vm.prank(alice);
        token.transfer(address(pair), 9_900 ether);
        assertEq(token.balanceOf(alice), 0);
        assertEq(token.balanceOf(taxRecipient), 199 ether);
    }

    /// Regression: the pair is pre-created and registered at launch while
    /// curve buyers already hold tokens. If holders could transfer into
    /// the pair before graduation they could mint LP against donated
    /// WBNB and brick seedPool (PairAlreadySeeded forever, graduation BNB
    /// trapped). Every pair transfer except curve seeding must revert
    /// until enablePairTrading.
    function test_pairLockedUntilTradingEnabled() public {
        vm.prank(address(factory));
        token.setPair(address(pair));
        _buy(alice, 10_000 ether); // alice holds 9_900 before graduation

        // Holder -> pair (the pre-seed donation) reverts.
        vm.expectRevert(abi.encodeWithSelector(TaxToken.PairTradingLocked.selector, address(pair)));
        vm.prank(alice);
        token.transfer(address(pair), 1_000 ether);

        // Pair -> holder reverts too, as does tax-recipient -> pair.
        vm.expectRevert(abi.encodeWithSelector(TaxToken.PairTradingLocked.selector, address(pair)));
        vm.prank(address(pair));
        token.transfer(alice, 1 ether);
        vm.expectRevert(abi.encodeWithSelector(TaxToken.PairTradingLocked.selector, address(pair)));
        vm.prank(taxRecipient);
        token.transfer(address(pair), 1 ether);

        // Zero-amount pair transfers are exempt (pass 53): the real
        // PancakePair.skim() transfers both tokens unconditionally
        // during seedPool, and the zero TaxToken leg must not brick
        // graduation. Balances do not move.
        vm.prank(address(pair));
        assertTrue(token.transfer(alice, 0));
        vm.prank(alice);
        assertTrue(token.transfer(address(pair), 0));
        assertEq(token.balanceOf(address(pair)), 0);

        // Only the curve may enable (pass 59: factory seat removed),
        // and only once.
        vm.expectRevert(abi.encodeWithSelector(TaxToken.NotCurve.selector, alice));
        vm.prank(alice);
        token.enablePairTrading();
        vm.expectRevert(abi.encodeWithSelector(TaxToken.NotCurve.selector, address(factory)));
        vm.prank(address(factory));
        token.enablePairTrading();
        assertFalse(token.pairTradingEnabled());
        vm.prank(address(curve));
        token.enablePairTrading();
        vm.expectRevert(TaxToken.PairTradingAlreadyEnabled.selector);
        vm.prank(address(curve));
        token.enablePairTrading();

        // After enabling, holder -> pair is a normal taxed sell.
        vm.prank(alice);
        token.transfer(address(pair), 1_000 ether);
        assertEq(token.balanceOf(address(pair)), 990 ether);
    }

    function test_enablePairTradingRequiresPair() public {
        // Curve seat, but no pair registered yet.
        vm.expectRevert(TaxToken.PairNotSet.selector);
        vm.prank(address(curve));
        token.enablePairTrading();
        // Pass 59: the factory has no seat at all, pair or not.
        vm.expectRevert(abi.encodeWithSelector(TaxToken.NotCurve.selector, address(factory)));
        vm.prank(address(factory));
        token.enablePairTrading();
    }

    function test_setPairOnlyFactoryOnce() public {
        vm.expectRevert(abi.encodeWithSelector(TaxToken.NotFactory.selector, alice));
        vm.prank(alice);
        token.setPair(address(pair));

        vm.expectRevert(abi.encodeWithSelector(TaxToken.NotContract.selector, alice));
        vm.prank(address(factory));
        token.setPair(alice);

        vm.expectRevert(TaxToken.InvalidParams.selector);
        vm.prank(address(factory));
        token.setPair(address(curve));

        vm.prank(address(factory));
        token.setPair(address(pair));
        assertEq(token.pair(), address(pair));

        MockMarket other = new MockMarket();
        vm.expectRevert(abi.encodeWithSelector(TaxToken.PairAlreadySet.selector, address(pair)));
        vm.prank(address(factory));
        token.setPair(address(other));
    }

    function test_transferFromSpendsGrossAllowanceAndTaxes() public {
        _buy(alice, 10_000 ether);
        vm.prank(alice);
        token.approve(bob, 5_000 ether);
        vm.prank(bob);
        token.transferFrom(alice, address(curve), 5_000 ether); // sell via spender
        assertEq(token.allowance(alice, bob), 0);
        assertEq(token.balanceOf(alice), 9_900 ether - 5_000 ether);
        assertEq(token.balanceOf(taxRecipient), 100 ether + 50 ether);
    }

    function test_taxRoundingFloor() public {
        (uint256 tax, bool isBuy) = token.taxFor(address(curve), alice, 99);
        assertEq(tax, 0);
        assertTrue(isBuy);
        (tax, isBuy) = token.taxFor(alice, address(curve), 199);
        assertEq(tax, 1);
        assertFalse(isBuy);
        (tax,) = token.taxFor(alice, bob, 10_000 ether);
        assertEq(tax, 0);
    }

    function test_reverts() public {
        vm.expectRevert(TaxToken.ZeroAddress.selector);
        vm.prank(address(curve));
        token.transfer(address(0), 1);

        vm.expectRevert(
            abi.encodeWithSelector(TaxToken.InsufficientBalance.selector, alice, 0, 1)
        );
        vm.prank(alice);
        token.transfer(bob, 1);

        _buy(alice, 1_000 ether);
        vm.expectRevert(
            abi.encodeWithSelector(TaxToken.InsufficientAllowance.selector, bob, 0, 1)
        );
        vm.prank(bob);
        token.transferFrom(alice, bob, 1);
    }

    function test_constructorValidation() public {
        vm.expectRevert(TaxToken.InvalidParams.selector);
        new TaxToken("", "QCAT", SUPPLY, creator, address(curve), address(factory), taxRecipient);
        vm.expectRevert(TaxToken.InvalidParams.selector);
        new TaxToken("Quantum Cat", "QCAT", 0, creator, address(curve), address(factory), taxRecipient);
        vm.expectRevert(TaxToken.ZeroAddress.selector);
        new TaxToken(
            "Quantum Cat", "QCAT", SUPPLY, address(0), address(curve), address(factory), taxRecipient
        );
        // EOA curve/factory rejected.
        vm.expectRevert(abi.encodeWithSelector(TaxToken.NotContract.selector, alice));
        new TaxToken("Quantum Cat", "QCAT", SUPPLY, creator, alice, address(factory), taxRecipient);
        vm.expectRevert(abi.encodeWithSelector(TaxToken.NotContract.selector, alice));
        new TaxToken("Quantum Cat", "QCAT", SUPPLY, creator, address(curve), alice, taxRecipient);
    }

    /// Review pass 5: identity collisions that would corrupt tax
    /// classification fail closed at construction / pair registration.
    function test_identityCollisionsRejected() public {
        // taxRecipient == curve or factory: recipient exemption would
        // swallow every trade's tax.
        vm.expectRevert(TaxToken.InvalidParams.selector);
        new TaxToken(
            "Quantum Cat", "QCAT", SUPPLY, creator, address(curve), address(factory), address(curve)
        );
        vm.expectRevert(TaxToken.InvalidParams.selector);
        new TaxToken(
            "Quantum Cat", "QCAT", SUPPLY, creator, address(curve), address(factory), address(factory)
        );
        // curve == factory: supply holder could also register the pair.
        vm.expectRevert(TaxToken.InvalidParams.selector);
        new TaxToken(
            "Quantum Cat", "QCAT", SUPPLY, creator, address(curve), address(curve), taxRecipient
        );

        // pair == factory / taxRecipient / curve / token itself.
        vm.startPrank(address(factory));
        vm.expectRevert(TaxToken.InvalidParams.selector);
        token.setPair(address(factory));
        vm.expectRevert(TaxToken.InvalidParams.selector);
        token.setPair(taxRecipient);
        vm.expectRevert(TaxToken.InvalidParams.selector);
        token.setPair(address(curve));
        vm.expectRevert(TaxToken.InvalidParams.selector);
        token.setPair(address(token));
        // Failed attempts do not consume the one registration slot.
        token.setPair(address(pair));
        vm.stopPrank();
        assertEq(token.pair(), address(pair));
    }
}
