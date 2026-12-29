// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {TaxToken} from "../src/TaxToken.sol";
import {TaxDistributor, ITaxTokenView} from "../src/TaxDistributor.sol";

/// @dev Stand-in for the bonding curve / factory: only needs code at the
/// address; tests prank it to move tokens / initialize.
contract MockDistributorMarket {}

contract TaxDistributorTest is Test {
    uint256 internal constant SUPPLY = 1_000_000_000 ether;

    MockDistributorMarket internal curve;
    MockDistributorMarket internal factory;
    MockDistributorMarket internal takeover;
    address internal creator = address(0xC0FFEE);
    address internal platform = address(0xB1A7F0);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);
    TaxDistributor internal distributor;
    TaxToken internal token;

    function setUp() public {
        curve = new MockDistributorMarket();
        factory = new MockDistributorMarket();
        takeover = new MockDistributorMarket();
        // 70/30 here is only a test input; the production split is a
        // factory constructor argument still to be chosen by CC.
        distributor = new TaxDistributor(address(factory), creator, platform, 7_000, address(takeover));
        token = new TaxToken(
            "Quantum Cat", "QCAT", SUPPLY, creator, address(curve), address(factory), address(distributor)
        );
        vm.prank(address(factory));
        distributor.initialize(ITaxTokenView(address(token)));
    }

    /// @dev Buy from the curve so real 1% tax lands in the distributor.
    function _accrueTax(uint256 buyAmount) internal {
        vm.prank(address(curve));
        token.transfer(alice, buyAmount);
    }

    function test_distributeSplitsAccruedTax() public {
        _accrueTax(10_000 ether); // 100 ether tax to distributor
        (uint256 balance, uint256 creatorAmount, uint256 platformAmount) = distributor.pending();
        assertEq(balance, 100 ether);
        assertEq(creatorAmount, 70 ether);
        assertEq(platformAmount, 30 ether);

        // Permissionless: an unrelated caller can trigger the payout,
        // and payout transfers are tax-exempt (exact amounts arrive).
        vm.prank(bob);
        distributor.distribute();
        assertEq(token.balanceOf(creator), 70 ether);
        assertEq(token.balanceOf(platform), 30 ether);
        assertEq(token.balanceOf(address(distributor)), 0);
        assertEq(distributor.totalToCreator(), 70 ether);
        assertEq(distributor.totalToPlatform(), 30 ether);

        vm.expectRevert(TaxDistributor.NothingToDistribute.selector);
        distributor.distribute();
    }

    function test_splitRoundingDustToPlatform() public {
        TaxDistributor odd = new TaxDistributor(address(factory), creator, platform, 3_333, address(takeover));
        TaxToken oddToken = new TaxToken("Odd", "ODD", SUPPLY, creator, address(curve), address(factory), address(odd));
        vm.prank(address(factory));
        odd.initialize(ITaxTokenView(address(oddToken)));

        // Direct transfer to the tax recipient is exempt, so exactly
        // 101 wei arrive; creator floor(101 * 3333 / 10000) = 33.
        vm.prank(address(curve));
        oddToken.transfer(alice, 10_000); // alice gets 9_900, tax 100 to odd
        vm.prank(alice);
        oddToken.transfer(address(odd), 1);
        (, uint256 creatorAmount, uint256 platformAmount) = odd.pending();
        assertEq(creatorAmount, 33);
        assertEq(platformAmount, 68);
        odd.distribute();
        assertEq(oddToken.balanceOf(creator), 33);
        assertEq(oddToken.balanceOf(platform), 68);
    }

    function test_shareEdgesZeroAndFull() public {
        TaxDistributor allPlatform = new TaxDistributor(address(factory), creator, platform, 0, address(takeover));
        TaxToken t1 = new TaxToken("A", "A", SUPPLY, creator, address(curve), address(factory), address(allPlatform));
        vm.prank(address(factory));
        allPlatform.initialize(ITaxTokenView(address(t1)));
        vm.prank(address(curve));
        t1.transfer(alice, 10_000 ether);
        allPlatform.distribute();
        assertEq(t1.balanceOf(creator), 0);
        assertEq(t1.balanceOf(platform), 100 ether);

        TaxDistributor allCreator = new TaxDistributor(address(factory), creator, platform, 10_000, address(takeover));
        TaxToken t2 = new TaxToken("B", "B", SUPPLY, creator, address(curve), address(factory), address(allCreator));
        vm.prank(address(factory));
        allCreator.initialize(ITaxTokenView(address(t2)));
        vm.prank(address(curve));
        t2.transfer(alice, 10_000 ether);
        allCreator.distribute();
        assertEq(t2.balanceOf(creator), 100 ether);
        assertEq(t2.balanceOf(platform), 0);
    }

    function test_initializeValidation() public {
        TaxDistributor fresh = new TaxDistributor(address(factory), creator, platform, 5_000, address(takeover));
        TaxToken bound = new TaxToken("C", "C", SUPPLY, creator, address(curve), address(factory), address(fresh));

        // Before initialize: distribute/pending revert.
        vm.expectRevert(TaxDistributor.NotInitialized.selector);
        fresh.distribute();
        vm.expectRevert(TaxDistributor.NotInitialized.selector);
        fresh.pending();

        // Only the factory may initialize.
        vm.expectRevert(abi.encodeWithSelector(TaxDistributor.NotFactory.selector, alice));
        vm.prank(alice);
        fresh.initialize(ITaxTokenView(address(bound)));

        // EOA token rejected.
        vm.expectRevert(abi.encodeWithSelector(TaxDistributor.NotContract.selector, alice));
        vm.prank(address(factory));
        fresh.initialize(ITaxTokenView(alice));

        // Token naming a different tax recipient rejected.
        vm.expectRevert(TaxDistributor.TokenMismatch.selector);
        vm.prank(address(factory));
        fresh.initialize(ITaxTokenView(address(token)));

        // Token naming this distributor but a different creator rejected.
        TaxToken wrongCreator = new TaxToken("D", "D", SUPPLY, bob, address(curve), address(factory), address(fresh));
        vm.expectRevert(TaxDistributor.TokenMismatch.selector);
        vm.prank(address(factory));
        fresh.initialize(ITaxTokenView(address(wrongCreator)));

        vm.prank(address(factory));
        fresh.initialize(ITaxTokenView(address(bound)));
        assertEq(address(fresh.token()), address(bound));

        // Exactly once.
        vm.expectRevert(TaxDistributor.AlreadyInitialized.selector);
        vm.prank(address(factory));
        fresh.initialize(ITaxTokenView(address(bound)));
    }

    function test_constructorValidation() public {
        vm.expectRevert(TaxDistributor.InvalidParams.selector);
        new TaxDistributor(address(factory), creator, platform, 10_001, address(takeover));
        vm.expectRevert(TaxDistributor.ZeroAddress.selector);
        new TaxDistributor(address(0), creator, platform, 5_000, address(takeover));
        vm.expectRevert(TaxDistributor.ZeroAddress.selector);
        new TaxDistributor(address(factory), address(0), platform, 5_000, address(takeover));
        vm.expectRevert(TaxDistributor.ZeroAddress.selector);
        new TaxDistributor(address(factory), creator, address(0), 5_000, address(takeover));
        // EOA factory rejected (it is the only initializer).
        vm.expectRevert(abi.encodeWithSelector(TaxDistributor.NotContract.selector, alice));
        new TaxDistributor(alice, creator, platform, 5_000, address(takeover));
        // EOA takeover rejected (it can redirect the creator share).
        vm.expectRevert(abi.encodeWithSelector(TaxDistributor.NotContract.selector, alice));
        new TaxDistributor(address(factory), creator, platform, 5_000, alice);
    }

    function test_creatorBeneficiaryRedirectTakeoverOnly() public {
        assertEq(distributor.creatorBeneficiary(), creator);
        // Nobody but the takeover contract can redirect.
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(TaxDistributor.NotTakeover.selector, alice));
        distributor.setCreatorBeneficiary(bob);
        vm.prank(creator);
        vm.expectRevert(abi.encodeWithSelector(TaxDistributor.NotTakeover.selector, creator));
        distributor.setCreatorBeneficiary(bob);

        // Trapping / leaking beneficiaries rejected even from takeover
        // (review pass 2, execution-time re-check).
        // Pass 7 adds platform: redirecting there would merge the
        // creator 70% into the platform side (100% platform).
        address[6] memory bad =
            [address(distributor), address(token), address(takeover), address(factory), address(curve), platform];
        for (uint256 i = 0; i < bad.length; i++) {
            vm.prank(address(takeover));
            vm.expectRevert(TaxDistributor.InvalidParams.selector);
            distributor.setCreatorBeneficiary(bad[i]);
        }
        MockDistributorMarket pairMock = new MockDistributorMarket();
        vm.prank(address(factory));
        token.setPair(address(pairMock));
        vm.prank(address(takeover));
        vm.expectRevert(TaxDistributor.InvalidParams.selector);
        distributor.setCreatorBeneficiary(address(pairMock));
        assertEq(distributor.creatorBeneficiary(), creator);

        vm.prank(address(takeover));
        distributor.setCreatorBeneficiary(bob);
        assertEq(distributor.creatorBeneficiary(), bob);

        // Creator share now lands with bob; platform share unchanged.
        _accrueTax(10_000 ether); // 100 ether tax
        distributor.distribute();
        assertEq(token.balanceOf(creator), 0);
        assertEq(token.balanceOf(bob), 70 ether);
        assertEq(token.balanceOf(platform), 30 ether);
    }
}
