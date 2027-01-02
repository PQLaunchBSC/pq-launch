// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {ISigVerifier} from "../src/ISigVerifier.sol";
import {LaunchPermit} from "../src/LaunchPermit.sol";
import {Launchpad} from "../src/Launchpad.sol";
import {TokenFactory} from "../src/TokenFactory.sol";
import {TaxToken} from "../src/TaxToken.sol";
import {BondingCurve} from "../src/BondingCurve.sol";
import {TaxDistributor, TaxDistributorDeployer} from "../src/TaxDistributor.sol";
import {RevenueTakeover} from "../src/RevenueTakeover.sol";
import {LaunchDeployer, ILaunchDeployer} from "../src/LaunchDeployer.sol";
import {VerifierKernels} from "../src/VerifierKernels.sol";
import {ZKNOX_dilithium65} from "../vendor-verity/src/ZKNOX_dilithium65.sol";
import {MATRIX65_HASH} from "../vendor-verity/src/ZKNOX_matrix65.sol";
import {FUSED65_HASH} from "../vendor-verity/src/ZKNOX_fused65.sol";

/// @dev Same mock convention as LaunchPermit.t.sol: signature == digest.
contract FactoryMockVerifier is ISigVerifier {
    function setKey(bytes calldata key) external pure returns (bytes memory) {
        return key;
    }

    function verify(bytes calldata, bytes32 hash, bytes calldata signature) external pure returns (bytes4) {
        return
            keccak256(signature) == keccak256(abi.encodePacked(hash))
                ? ISigVerifier.verify.selector
                : bytes4(0xffffffff);
    }
}

/// @dev Route-B verifier stand-in: also exposes the F1600 helper, which
/// is what makes setLaunchpad apply the helper/kernel blacklist.
contract FactoryMockRouteBVerifier is FactoryMockVerifier {
    address public f1600Helper;

    constructor(address helper_) {
        f1600Helper = helper_;
    }
}

interface IFactoryErc20Like {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @dev Minimal WBNB: wrap native BNB 1:1, plain transfers.
contract FactoryMockWBNB {
    mapping(address account => uint256 balance) public balanceOf;

    function deposit() external payable {
        balanceOf[msg.sender] += msg.value;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "WBNB balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// @dev Minimal PancakeSwap V2 pair: first mint issues sqrt(amount0*amount1)
/// minus the 1000-wei minimum liquidity, like the real pair.
contract FactoryMockPair {
    address public token0;
    address public token1;
    uint256 public totalSupply;
    uint256 public reserve0;
    uint256 public reserve1;
    mapping(address account => uint256 balance) public balanceOf;

    constructor(address token0_, address token1_) {
        token0 = token0_;
        token1 = token1_;
    }

    function mint(address to) external returns (uint256 liquidity) {
        require(totalSupply == 0, "mock: first mint only");
        uint256 amount0 = IFactoryErc20Like(token0).balanceOf(address(this)) - reserve0;
        uint256 amount1 = IFactoryErc20Like(token1).balanceOf(address(this)) - reserve1;
        liquidity = _sqrt(amount0 * amount1) - 1000;
        totalSupply = liquidity + 1000;
        balanceOf[to] = liquidity;
        reserve0 = IFactoryErc20Like(token0).balanceOf(address(this));
        reserve1 = IFactoryErc20Like(token1).balanceOf(address(this));
    }

    /// @dev Like the real pair: skim sends balances above reserves.
    function skim(address to) external {
        uint256 amount0 = IFactoryErc20Like(token0).balanceOf(address(this)) - reserve0;
        uint256 amount1 = IFactoryErc20Like(token1).balanceOf(address(this)) - reserve1;
        // Real PancakePair.skim transfers BOTH tokens unconditionally,
        // zero amounts included (pass 53); conditional mocks hid the
        // pair-lock interaction that bricked seedPool.
        IFactoryErc20Like(token0).transfer(to, amount0);
        IFactoryErc20Like(token1).transfer(to, amount1);
    }

    function _sqrt(uint256 y) private pure returns (uint256 z) {
        if (y > 3) {
            z = y;
            uint256 x = y / 2 + 1;
            while (x < z) {
                z = x;
                x = (y / x + x) / 2;
            }
        } else if (y != 0) {
            z = 1;
        }
    }
}

/// @dev Minimal PancakeSwap V2 factory: one pair per token pair.
contract FactoryMockPancakeFactory {
    mapping(address => mapping(address => address)) public getPair;

    function createPair(address tokenA, address tokenB) external returns (address pair) {
        require(getPair[tokenA][tokenB] == address(0), "pair exists");
        (address token0, address token1) = tokenA < tokenB ? (tokenA, tokenB) : (tokenB, tokenA);
        pair = address(new FactoryMockPair(token0, token1));
        getPair[tokenA][tokenB] = pair;
        getPair[tokenB][tokenA] = pair;
    }
}

/// @dev Fresh deployer for self-collision tests: a new contract's nonce is
/// 1, so its first CREATE address is predictable without depending on the
/// test contract's nonce bookkeeping.
contract FactoryDeployer {
    function deploy(
        address platform_,
        address lpRecipient_,
        address pancakeFactory_,
        address wbnb_,
        address takeover_,
        address distributorDeployer_,
        address launchDeployer_
    ) external returns (TokenFactory) {
        return new TokenFactory(
            platform_,
            5_000,
            10 ether,
            20 ether,
            8_000,
            pancakeFactory_,
            wbnb_,
            lpRecipient_,
            takeover_,
            distributorDeployer_,
            launchDeployer_
        );
    }
}

/// @dev Pass 38: distributor deployer that returns a wrong split.
contract BadDistributorDeployer {
    function deploy(address factory_, address creator_, address platform_, uint256, address takeover_)
        external
        returns (TaxDistributor)
    {
        return new TaxDistributor(factory_, creator_, platform_, 9_999, takeover_);
    }
}


/// @dev Pass 51: launch deployer that returns a token naming the wrong
/// creator (curve economics correct), so only the factory's returned-
/// config verification can catch it.
contract BadLaunchDeployer is ILaunchDeployer {
    function deploy(
        address factory_,
        uint256 virtualBnbReserve_,
        uint256 tokensForSale_,
        uint256 graduationThreshold_,
        string calldata name_,
        string calldata symbol_,
        uint256 totalSupply_,
        address,
        address distributor_
    ) external returns (BondingCurve curve, TaxToken token) {
        curve = new BondingCurve(factory_, virtualBnbReserve_, tokensForSale_, graduationThreshold_);
        token = new TaxToken(
            name_, symbol_, totalSupply_, address(0xBAD), address(curve), factory_, distributor_
        );
    }
}

contract TokenFactoryTest is Test {
    uint256 internal constant SUPPLY = 1_000_000_000 ether;
    uint256 internal constant VIRTUAL_BNB = 10 ether;
    uint256 internal constant THRESHOLD = 20 ether;
    uint256 internal constant FOR_SALE_BPS = 8_000; // 80% curve / 20% LP reserve
    uint256 internal constant CREATOR_SHARE_BPS = 5_000;

    FactoryMockPancakeFactory internal pancakeFactory;
    FactoryMockWBNB internal wbnb;
    LaunchPermit internal permit;
    TokenFactory internal factory;
    RevenueTakeover internal takeover;
    TaxDistributorDeployer internal distributorDeployer;
    LaunchDeployer internal launchDeployer;
    Launchpad internal pad;
    bytes internal pk = hex"aabbcc";
    address internal creator = address(0xC0FFEE);
    address internal platform = address(0x91A7);
    address internal lpRecipient = address(0xdead);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);
    uint256 internal expiry = 1_900_000_000;

    function setUp() public {
        pancakeFactory = new FactoryMockPancakeFactory();
        wbnb = new FactoryMockWBNB();
        permit = new LaunchPermit(new FactoryMockVerifier(), keccak256(pk));
        takeover = new RevenueTakeover();
        distributorDeployer = new TaxDistributorDeployer();
        launchDeployer = new LaunchDeployer();
        factory = new TokenFactory(
            platform,
            CREATOR_SHARE_BPS,
            VIRTUAL_BNB,
            THRESHOLD,
            FOR_SALE_BPS,
            address(pancakeFactory),
            address(wbnb),
            lpRecipient,
            address(takeover),
            address(distributorDeployer),
            address(launchDeployer)
        );
        takeover.setFactory(address(factory));
        pad = new Launchpad(permit, factory);
        permit.setConsumer(address(pad));
        factory.setLaunchpad(address(pad));
        vm.warp(1_800_000_000);
        vm.deal(alice, 1_000 ether);
        vm.deal(bob, 1_000 ether);
    }

    function _params() internal view returns (LaunchPermit.LaunchParams memory) {
        return LaunchPermit.LaunchParams({
            name: "Quantum Cat",
            symbol: "QCAT",
            totalSupply: SUPPLY,
            creator: creator,
            metadataHash: keccak256("ipfs://example")
        });
    }

    function _launch(LaunchPermit.LaunchParams memory params, uint256 nonce) internal returns (address token) {
        LaunchPermit.Permit memory p = LaunchPermit.Permit({
            launcher: creator, launchParamsHash: permit.hashLaunchParams(params), nonce: nonce, expiry: expiry
        });
        bytes memory sig = abi.encodePacked(permit.permitDigest(p));
        vm.prank(creator);
        token = pad.launch(pk, params, p, sig);
    }

    /// @dev Full item-1 lifecycle in one test: permit launch -> curve trades
    /// with tax -> graduation -> pool seeding into the pre-created pair ->
    /// tax distribution. This is the integration the pieces were built for.
    function test_endToEndLaunchTradeGraduateSeedDistribute() public {
        address tokenAddr = _launch(_params(), 1);
        TaxToken token = TaxToken(tokenAddr);
        BondingCurve curve = BondingCurve(factory.curveOf(tokenAddr));
        TaxDistributor distributor = TaxDistributor(factory.distributorOf(tokenAddr));
        address pair = factory.pairOf(tokenAddr);

        // Wiring: supply in curve, pair pre-created + registered + empty,
        // distributor is the tax recipient, economics as configured.
        assertEq(factory.tokenCount(), 1);
        assertEq(token.balanceOf(address(curve)), SUPPLY);
        assertEq(token.pair(), pair);
        assertEq(pancakeFactory.getPair(tokenAddr, address(wbnb)), pair);
        assertEq(FactoryMockPair(pair).totalSupply(), 0);
        assertEq(token.taxRecipient(), address(distributor));
        // Takeover wiring: factory + distributor point at the singleton,
        // creator share starts with the creator.
        assertEq(factory.takeover(), address(takeover));
        assertEq(takeover.factory(), address(factory));
        assertEq(distributor.takeover(), address(takeover));
        assertEq(distributor.creatorBeneficiary(), creator);
        assertEq(curve.tokensForSale(), SUPPLY * FOR_SALE_BPS / 10_000);
        assertEq(curve.lpTokenReserve(), SUPPLY - SUPPLY * FOR_SALE_BPS / 10_000);
        assertEq(curve.lpRecipient(), lpRecipient);

        // Curve buy: 1% tax accrues to the distributor.
        vm.prank(alice);
        uint256 netOut = curve.buy{value: 1 ether}(0);
        assertTrue(netOut > 0);
        assertEq(token.balanceOf(alice), netOut);
        uint256 taxAccrued = token.balanceOf(address(distributor));
        assertTrue(taxAccrued > 0);

        // Buy up to the threshold: graduates and halts trading.
        vm.prank(bob);
        curve.buy{value: THRESHOLD - 1 ether}(0);
        assertTrue(curve.graduated());
        assertEq(curve.realBnb(), THRESHOLD);

        // Seed into the pre-created pair: exact LP reserve + all BNB,
        // LP minted to the burn recipient, curve never holds LP.
        uint256 lpReserve = curve.lpTokenReserve();
        (address seededPair, uint256 liquidity) = curve.seedPool();
        assertEq(seededPair, pair);
        assertTrue(liquidity > 0);
        assertEq(token.balanceOf(pair), lpReserve);
        assertEq(wbnb.balanceOf(pair), THRESHOLD);
        assertEq(FactoryMockPair(pair).balanceOf(lpRecipient), liquidity);
        assertEq(FactoryMockPair(pair).balanceOf(address(curve)), 0);
        assertEq(curve.realBnb(), 0);

        // Distribute accrued tax 50/50 (dust to platform).
        uint256 balance = token.balanceOf(address(distributor));
        assertTrue(balance >= taxAccrued);
        distributor.distribute();
        assertEq(token.balanceOf(creator), balance / 2);
        assertEq(token.balanceOf(platform), balance - balance / 2);
        assertEq(token.balanceOf(address(distributor)), 0);
    }

    function test_createTokenOnlyLaunchpad() public {
        LaunchPermit.LaunchParams memory params = _params();
        // Strangers cannot mint without a permit by calling the factory.
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(TokenFactory.NotLaunchpad.selector, alice));
        factory.createToken(params);
        // Not even the creator or the deployer (this test contract).
        vm.prank(creator);
        vm.expectRevert(abi.encodeWithSelector(TokenFactory.NotLaunchpad.selector, creator));
        factory.createToken(params);
        vm.expectRevert(abi.encodeWithSelector(TokenFactory.NotLaunchpad.selector, address(this)));
        factory.createToken(params);
        assertEq(factory.tokenCount(), 0);
    }

    function test_setLaunchpadOnceDeployerOnlyContractOnly() public {
        TokenFactory fresh = new TokenFactory(
            platform,
            CREATOR_SHARE_BPS,
            VIRTUAL_BNB,
            THRESHOLD,
            FOR_SALE_BPS,
            address(pancakeFactory),
            address(wbnb),
            lpRecipient,
            address(takeover),
            address(distributorDeployer),
            address(launchDeployer)
        );
        // Unwired factory refuses creation (launchpad is still zero).
        LaunchPermit.LaunchParams memory params = _params();
        vm.expectRevert(abi.encodeWithSelector(TokenFactory.NotLaunchpad.selector, address(this)));
        fresh.createToken(params);
        // EOA launchpad rejected; non-deployer rejected.
        vm.expectRevert(abi.encodeWithSelector(TokenFactory.NotContract.selector, alice));
        fresh.setLaunchpad(alice);
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(TokenFactory.NotDeployer.selector, alice));
        fresh.setLaunchpad(address(pad));
        // Pass 38: pad is bound to the setUp factory, not fresh — a
        // stale/miswired launchpad is refused, slot stays open.
        vm.expectRevert(abi.encodeWithSelector(TokenFactory.WiringMismatch.selector, address(pad)));
        fresh.setLaunchpad(address(pad));
        assertEq(fresh.launchpad(), address(0));
        Launchpad freshPad = new Launchpad(permit, fresh);
        fresh.setLaunchpad(address(freshPad));
        vm.expectRevert(
            abi.encodeWithSelector(TokenFactory.LaunchpadAlreadySet.selector, address(freshPad))
        );
        fresh.setLaunchpad(address(freshPad));
    }

    function test_secondLaunchGetsOwnCurvePairDistributor() public {
        address first = _launch(_params(), 1);
        LaunchPermit.LaunchParams memory params2 = _params();
        params2.name = "Quantum Dog";
        params2.symbol = "QDOG";
        address second = _launch(params2, 2);
        assertTrue(first != second);
        assertEq(factory.tokenCount(), 2);
        assertTrue(factory.curveOf(first) != factory.curveOf(second));
        assertTrue(factory.pairOf(first) != factory.pairOf(second));
        assertTrue(factory.distributorOf(first) != factory.distributorOf(second));
        assertEq(TaxToken(second).balanceOf(factory.curveOf(second)), SUPPLY);
    }

    function test_dustSupplyRejectedWithoutBurningPermit() public {
        LaunchPermit.LaunchParams memory params = _params();
        // Pass 54: one below the supply floor (Launchpad refuses
        // before the permit burns; the factory refuses it too).
        params.totalSupply = factory.MIN_TOTAL_SUPPLY() - 1;
        LaunchPermit.Permit memory p = LaunchPermit.Permit({
            launcher: creator, launchParamsHash: permit.hashLaunchParams(params), nonce: 7, expiry: expiry
        });
        bytes memory sig = abi.encodePacked(permit.permitDigest(p));
        vm.prank(creator);
        vm.expectRevert(Launchpad.InvalidParams.selector);
        pad.launch(pk, params, p, sig);
        assertFalse(permit.nonceUsed(creator, 7));
        assertEq(factory.tokenCount(), 0);
    }

    /// Pass 54: at exactly MIN_TOTAL_SUPPLY the curve still
    /// graduates even in the worst partial-buy sequence — buy all
    /// but 1 wei of the threshold, then the final wei must still
    /// quote >= 1 token-wei (dust supplies quoted 0 here and
    /// trapped the BNB) — and seedPool then succeeds, after which
    /// lpTokenReserve() reports 0 and the balance invariant holds.
    function test_minSupplyGraduatesAndSeeds() public {
        LaunchPermit.LaunchParams memory params = _params();
        params.totalSupply = factory.MIN_TOTAL_SUPPLY();
        address tokenAddr = _launch(params, 8);
        TaxToken token = TaxToken(tokenAddr);
        BondingCurve curve = BondingCurve(factory.curveOf(tokenAddr));
        uint256 lpReserve = curve.lpTokenReserve();
        assertEq(lpReserve, params.totalSupply - curve.tokensForSale());
        assertGt(lpReserve, 0);

        vm.prank(alice);
        curve.buy{value: THRESHOLD - 1}(0);
        assertFalse(curve.graduated());
        assertEq(curve.realBnb(), THRESHOLD - 1);
        (, uint256 grossOut,,) = curve.quoteBuy(1);
        assertGt(grossOut, 0);
        vm.prank(bob);
        curve.buy{value: 1}(0);
        assertTrue(curve.graduated());
        assertEq(curve.realBnb(), THRESHOLD);
        assertEq(curve.lpTokenReserve(), lpReserve);

        (address pair, uint256 liquidity) = curve.seedPool();
        assertGt(liquidity, 0);
        assertEq(token.balanceOf(pair), lpReserve);
        assertEq(wbnb.balanceOf(pair), THRESHOLD);
        assertEq(curve.lpTokenReserve(), 0);
        assertEq(token.balanceOf(address(curve)), curve.lpTokenReserve() + curve.reserveToken());
    }

    function test_constructorValidation() public {
        vm.expectRevert(TokenFactory.InvalidParams.selector);
        new TokenFactory(
            platform,
            10_001,
            VIRTUAL_BNB,
            THRESHOLD,
            FOR_SALE_BPS,
            address(pancakeFactory),
            address(wbnb),
            lpRecipient,
            address(takeover),
            address(distributorDeployer),
            address(launchDeployer)
        );
        vm.expectRevert(TokenFactory.InvalidParams.selector);
        new TokenFactory(
            platform,
            CREATOR_SHARE_BPS,
            VIRTUAL_BNB,
            THRESHOLD,
            0,
            address(pancakeFactory),
            address(wbnb),
            lpRecipient,
            address(takeover),
            address(distributorDeployer),
            address(launchDeployer)
        );
        vm.expectRevert(TokenFactory.InvalidParams.selector);
        new TokenFactory(
            platform,
            CREATOR_SHARE_BPS,
            VIRTUAL_BNB,
            THRESHOLD,
            10_000,
            address(pancakeFactory),
            address(wbnb),
            lpRecipient,
            address(takeover),
            address(distributorDeployer),
            address(launchDeployer)
        );
        vm.expectRevert(TokenFactory.InvalidParams.selector);
        new TokenFactory(
            platform,
            CREATOR_SHARE_BPS,
            0,
            THRESHOLD,
            FOR_SALE_BPS,
            address(pancakeFactory),
            address(wbnb),
            lpRecipient,
            address(takeover),
            address(distributorDeployer),
            address(launchDeployer)
        );
        vm.expectRevert(abi.encodeWithSelector(TokenFactory.NotContract.selector, alice));
        new TokenFactory(
            platform,
            CREATOR_SHARE_BPS,
            VIRTUAL_BNB,
            THRESHOLD,
            FOR_SALE_BPS,
            alice,
            address(wbnb),
            lpRecipient,
            address(takeover),
            address(distributorDeployer),
            address(launchDeployer)
        );
        vm.expectRevert(TokenFactory.ZeroAddress.selector);
        new TokenFactory(
            address(0),
            CREATOR_SHARE_BPS,
            VIRTUAL_BNB,
            THRESHOLD,
            FOR_SALE_BPS,
            address(pancakeFactory),
            address(wbnb),
            lpRecipient,
            address(takeover),
            address(distributorDeployer),
            address(launchDeployer)
        );
        // EOA takeover rejected (it can redirect creator revenue).
        vm.expectRevert(abi.encodeWithSelector(TokenFactory.NotContract.selector, alice));
        new TokenFactory(
            platform,
            CREATOR_SHARE_BPS,
            VIRTUAL_BNB,
            THRESHOLD,
            FOR_SALE_BPS,
            address(pancakeFactory),
            address(wbnb),
            lpRecipient,
            alice,
            address(distributorDeployer),
            address(launchDeployer)
        );
        // EOA distributor deployer rejected.
        vm.expectRevert(abi.encodeWithSelector(TokenFactory.NotContract.selector, alice));
        new TokenFactory(
            platform,
            CREATOR_SHARE_BPS,
            VIRTUAL_BNB,
            THRESHOLD,
            FOR_SALE_BPS,
            address(pancakeFactory),
            address(wbnb),
            lpRecipient,
            address(takeover),
            alice,
            address(launchDeployer)
        );
    }

    /// @dev External so vm.expectRevert sees the constructor revert as a
    /// call-depth revert. Deployer is this test contract either way.
    function deployFactory(address platform_, address lpRecipient_) external returns (TokenFactory) {
        return new TokenFactory(
            platform_,
            CREATOR_SHARE_BPS,
            VIRTUAL_BNB,
            THRESHOLD,
            FOR_SALE_BPS,
            address(pancakeFactory),
            address(wbnb),
            lpRecipient_,
            address(takeover),
            address(distributorDeployer),
            address(launchDeployer)
        );
    }

    /// @notice Security review pass 6: platform / lpRecipient colliding
    /// with a system contract, each other, or the factory itself must
    /// fail closed at deployment (immutable split / LP destination).
    function test_constructorRejectsIdentityCollisions() public {
        // Colliding with the factory's own address: a fresh deployer's
        // first CREATE (nonce 1) is predictable.
        FactoryDeployer deployer1 = new FactoryDeployer();
        address predicted = vm.computeCreateAddress(address(deployer1), 1);
        vm.expectRevert(TokenFactory.InvalidParams.selector);
        deployer1.deploy(
            predicted, lpRecipient, address(pancakeFactory), address(wbnb), address(takeover), address(distributorDeployer),
            address(launchDeployer)
        );
        FactoryDeployer deployer2 = new FactoryDeployer();
        predicted = vm.computeCreateAddress(address(deployer2), 1);
        vm.expectRevert(TokenFactory.InvalidParams.selector);
        deployer2.deploy(
            platform, predicted, address(pancakeFactory), address(wbnb), address(takeover), address(distributorDeployer),
            address(launchDeployer)
        );
        address[5] memory platformCollisions = [
            address(takeover), address(pancakeFactory), address(wbnb), address(distributorDeployer), lpRecipient
        ];
        for (uint256 i = 0; i < platformCollisions.length; i++) {
            vm.expectRevert(TokenFactory.InvalidParams.selector);
            this.deployFactory(platformCollisions[i], lpRecipient);
        }
        address[5] memory lpCollisions = [
            platform, address(takeover), address(pancakeFactory), address(wbnb), address(distributorDeployer)
        ];
        for (uint256 i = 0; i < lpCollisions.length; i++) {
            vm.expectRevert(TokenFactory.InvalidParams.selector);
            this.deployFactory(platform, lpCollisions[i]);
        }
        // The sane config still deploys.
        TokenFactory ok = this.deployFactory(platform, lpRecipient);
        assertEq(ok.platform(), platform);
        assertEq(ok.lpRecipient(), lpRecipient);
    }

    /// @dev External for expectRevert; system contracts in constructor
    /// order: pancakeFactory, wbnb, takeover, distributorDeployer,
    /// launchDeployer.
    function deployFactoryWithSystem(address[5] memory system) external returns (TokenFactory) {
        return new TokenFactory(
            platform,
            CREATOR_SHARE_BPS,
            VIRTUAL_BNB,
            THRESHOLD,
            FOR_SALE_BPS,
            system[0],
            system[1],
            lpRecipient,
            system[2],
            system[3],
            system[4]
        );
    }

    /// Pass 54: the system contracts must be mutually distinct, not
    /// just distinct from platform / LP recipient — every equal pair
    /// among {pancakeFactory, wbnb, takeover, distributorDeployer,
    /// launchDeployer} fails closed at deployment.
    function test_constructorRejectsSystemContractCollisions() public {
        address[5] memory base = [
            address(pancakeFactory),
            address(wbnb),
            address(takeover),
            address(distributorDeployer),
            address(launchDeployer)
        ];
        for (uint256 i = 0; i < 5; i++) {
            for (uint256 j = i + 1; j < 5; j++) {
                // Elementwise copy: memory array assignment aliases.
                address[5] memory system;
                for (uint256 k = 0; k < 5; k++) system[k] = base[k];
                system[j] = system[i];
                vm.expectRevert(TokenFactory.InvalidParams.selector);
                this.deployFactoryWithSystem(system);
            }
        }
        // The distinct config still deploys.
        TokenFactory ok = this.deployFactoryWithSystem(base);
        assertEq(ok.pancakeFactory(), base[0]);
        assertEq(ok.launchDeployer(), base[4]);
    }

    // Pass 38: dust supply (1 token for sale at 80%) and a distributor
    // deployed with the wrong split are refused, not wired silently.
    function test_dustSupplyAndBadDistributorRejected() public {
        LaunchPermit.LaunchParams memory dust = _params();
        dust.totalSupply = 2; // 80% of 2 = 1 for sale: untradeable curve
        vm.prank(address(pad));
        vm.expectRevert(TokenFactory.InvalidParams.selector);
        factory.createToken(dust);
        assertEq(factory.tokenCount(), 0);

        TokenFactory badFactory = new TokenFactory(
            platform,
            CREATOR_SHARE_BPS,
            VIRTUAL_BNB,
            THRESHOLD,
            FOR_SALE_BPS,
            address(pancakeFactory),
            address(wbnb),
            lpRecipient,
            address(takeover),
            address(new BadDistributorDeployer()),
            address(launchDeployer)
        );
        Launchpad badPad = new Launchpad(permit, badFactory);
        badFactory.setLaunchpad(address(badPad));
        vm.prank(address(badPad));
        vm.expectRevert(TokenFactory.InvalidParams.selector);
        badFactory.createToken(_params());
        assertEq(badFactory.tokenCount(), 0);
    }

    // Pass 51: the factory runtime exceeded EIP-170 (25,098 B) after
    // the pass-50 setLaunchpad checks, making the stack undeployable
    // while forge test stayed green (test deployments do not enforce
    // EIP-170). Curve/token creation moved to LaunchDeployer; pin
    // every stack contract's runtime size so this cannot regress
    // silently again.
    function test_stackContractsWithinEip170() public {
        assertLe(address(factory).code.length, 24_576);
        assertLe(address(launchDeployer).code.length, 24_576);
        assertLe(address(distributorDeployer).code.length, 24_576);
        assertLe(address(takeover).code.length, 24_576);
        assertLe(address(pad).code.length, 24_576);
        assertLe(address(permit).code.length, 24_576);
        // Per-launch contracts too: a curve/token/distributor over
        // the limit would make every launch revert at deployment
        // while the stack contracts above still fit.
        address tokenAddr = _launch(_params(), 1);
        assertLe(factory.curveOf(tokenAddr).code.length, 24_576);
        assertLe(tokenAddr.code.length, 24_576);
        assertLe(factory.distributorOf(tokenAddr).code.length, 24_576);
        // Real route-B verifier + F1600 helper + kernels. This also
        // pins the VerifierKernels derivation against the real
        // vendor deployment: nonce 1 must be the matrix kernel and
        // nonce 2 the forward kernel, by exact runtime codehash, so
        // a vendor update changing kernel creation order fails here
        // instead of silently stale-dating the blacklists that
        // derive kernel addresses (RevenueTakeover.propose,
        // TokenFactory.setLaunchpad, deploy script).
        address helper = _deployF1600Helper();
        ZKNOX_dilithium65 verifier = new ZKNOX_dilithium65(helper);
        assertLe(helper.code.length, 24_576);
        assertLe(address(verifier).code.length, 24_576);
        address matrixKernel = VerifierKernels.kernelAddress(address(verifier), 1);
        address forwardKernel = VerifierKernels.kernelAddress(address(verifier), 2);
        assertEq(matrixKernel.codehash, MATRIX65_HASH);
        assertEq(forwardKernel.codehash, FUSED65_HASH);
        assertLe(matrixKernel.code.length, 24_576);
        assertLe(forwardKernel.code.length, 24_576);
    }

    /// @dev Same vendored-helper deployment as LaunchPermitE2E.t.sol.
    function _deployF1600Helper() internal returns (address helper) {
        bytes memory hexText = bytes(vm.readFile("vendor-verity/test/f1600_65_v19_init.hex"));
        while (
            hexText.length > 0
                && (hexText[hexText.length - 1] == "\n" || hexText[hexText.length - 1] == "\r")
        ) {
            assembly ("memory-safe") {
                mstore(hexText, sub(mload(hexText), 1))
            }
        }
        bytes memory initCode = vm.parseBytes(string.concat("0x", string(hexText)));
        assembly ("memory-safe") {
            helper := create(0, add(initCode, 32), mload(initCode))
        }
        require(helper != address(0), "F1600 helper deploy failed");
    }

    // Platform / LP recipient equal to the verifier's F1600 helper
    // or either kernel traps the platform 30% / graduation LP in a
    // contract with no rescue path; setLaunchpad is the first point
    // where the verifier is known, so it must refuse all three
    // (previously only the deploy script checked the helper and
    // nothing checked the kernels).
    function test_setLaunchpadRejectsHelperAndKernelCollisions() public {
        address helper = address(new FactoryMockWBNB());
        FactoryMockRouteBVerifier routeB = new FactoryMockRouteBVerifier(helper);
        address matrixKernel = VerifierKernels.kernelAddress(address(routeB), 1);
        address forwardKernel = VerifierKernels.kernelAddress(address(routeB), 2);
        address[3] memory trapping = [helper, matrixKernel, forwardKernel];
        for (uint256 i = 0; i < trapping.length; i++) {
            LaunchPermit routeBPermit = new LaunchPermit(routeB, keccak256(pk));
            TokenFactory platformBad = new TokenFactory(
                trapping[i],
                CREATOR_SHARE_BPS,
                VIRTUAL_BNB,
                THRESHOLD,
                FOR_SALE_BPS,
                address(pancakeFactory),
                address(wbnb),
                lpRecipient,
                address(takeover),
                address(distributorDeployer),
                address(launchDeployer)
            );
            Launchpad platformPad = new Launchpad(routeBPermit, platformBad);
            vm.expectRevert(TokenFactory.InvalidParams.selector);
            platformBad.setLaunchpad(address(platformPad));

            TokenFactory lpBad = new TokenFactory(
                platform,
                CREATOR_SHARE_BPS,
                VIRTUAL_BNB,
                THRESHOLD,
                FOR_SALE_BPS,
                address(pancakeFactory),
                address(wbnb),
                trapping[i],
                address(takeover),
                address(distributorDeployer),
                address(launchDeployer)
            );
            Launchpad lpPad = new Launchpad(routeBPermit, lpBad);
            vm.expectRevert(TokenFactory.InvalidParams.selector);
            lpBad.setLaunchpad(address(lpPad));
        }
        // A clean platform/LP still wires against the same verifier.
        LaunchPermit cleanPermit = new LaunchPermit(routeB, keccak256(pk));
        TokenFactory clean = new TokenFactory(
            platform,
            CREATOR_SHARE_BPS,
            VIRTUAL_BNB,
            THRESHOLD,
            FOR_SALE_BPS,
            address(pancakeFactory),
            address(wbnb),
            lpRecipient,
            address(takeover),
            address(distributorDeployer),
            address(launchDeployer)
        );
        clean.setLaunchpad(address(new Launchpad(cleanPermit, clean)));
        assertTrue(clean.launchpad() != address(0));
    }

    // Pass 51: a launch deployer returning misconfigured curve/token
    // is refused, not wired silently; EOA launch deployer and
    // platform/LP colliding with it fail at construction; creator
    // equal to a system contract traps the creator share and is
    // refused at launch.
    function test_badLaunchDeployerAndCollisionsRejected() public {
        TokenFactory badFactory = new TokenFactory(
            platform,
            CREATOR_SHARE_BPS,
            VIRTUAL_BNB,
            THRESHOLD,
            FOR_SALE_BPS,
            address(pancakeFactory),
            address(wbnb),
            lpRecipient,
            address(takeover),
            address(distributorDeployer),
            address(new BadLaunchDeployer())
        );
        Launchpad badPad = new Launchpad(permit, badFactory);
        badFactory.setLaunchpad(address(badPad));
        vm.prank(address(badPad));
        vm.expectRevert(TokenFactory.InvalidParams.selector);
        badFactory.createToken(_params());
        assertEq(badFactory.tokenCount(), 0);

        vm.expectRevert(abi.encodeWithSelector(TokenFactory.NotContract.selector, alice));
        new TokenFactory(
            platform,
            CREATOR_SHARE_BPS,
            VIRTUAL_BNB,
            THRESHOLD,
            FOR_SALE_BPS,
            address(pancakeFactory),
            address(wbnb),
            lpRecipient,
            address(takeover),
            address(distributorDeployer),
            alice
        );
        vm.expectRevert(TokenFactory.InvalidParams.selector);
        this.deployFactory(address(launchDeployer), lpRecipient);
        vm.expectRevert(TokenFactory.InvalidParams.selector);
        this.deployFactory(platform, address(launchDeployer));

        LaunchPermit.LaunchParams memory params = _params();
        params.creator = address(takeover);
        vm.prank(address(pad));
        vm.expectRevert(TokenFactory.InvalidParams.selector);
        factory.createToken(params);
        params.creator = address(launchDeployer);
        vm.prank(address(pad));
        vm.expectRevert(TokenFactory.InvalidParams.selector);
        factory.createToken(params);
        assertEq(factory.tokenCount(), 0);
    }

    /// @dev Fresh factory + its Launchpad, not yet wired, so tests
    /// can observe the cached permit/verifier/helper getters before
    /// and after setLaunchpad (pass 59).
    function _freshFactoryWithPad(LaunchPermit permit_)
        internal
        returns (TokenFactory fresh, Launchpad freshPad)
    {
        fresh = new TokenFactory(
            platform,
            CREATOR_SHARE_BPS,
            VIRTUAL_BNB,
            THRESHOLD,
            FOR_SALE_BPS,
            address(pancakeFactory),
            address(wbnb),
            lpRecipient,
            address(takeover),
            address(distributorDeployer),
            address(launchDeployer)
        );
        freshPad = new Launchpad(permit_, fresh);
    }

    // Pass 59: creator equal to the permit, the verifier, its F1600
    // helper, either verifier kernel, or the LP recipient traps the
    // creator 70% (no rescue path; LP recipient is the burn/locker
    // destination), so createToken refuses all of them. The three
    // wiring addresses are cached in setLaunchpad (zero before,
    // exact values after). A clean creator still launches, and
    // creator == platform is deliberately not blocked (policy
    // decision pending with CC).
    function test_createTokenRejectsTrappingCreators() public {
        address helper = address(new FactoryMockWBNB());
        FactoryMockRouteBVerifier routeB = new FactoryMockRouteBVerifier(helper);
        LaunchPermit routeBPermit = new LaunchPermit(routeB, keccak256(pk));
        (TokenFactory fresh, Launchpad freshPad) = _freshFactoryWithPad(routeBPermit);
        assertEq(fresh.permitContract(), address(0));
        assertEq(fresh.verifier(), address(0));
        assertEq(fresh.f1600Helper(), address(0));
        fresh.setLaunchpad(address(freshPad));
        assertEq(fresh.permitContract(), address(routeBPermit));
        assertEq(fresh.verifier(), address(routeB));
        assertEq(fresh.f1600Helper(), helper);

        address[6] memory trapping = [
            address(routeBPermit),
            address(routeB),
            helper,
            VerifierKernels.kernelAddress(address(routeB), 1),
            VerifierKernels.kernelAddress(address(routeB), 2),
            lpRecipient
        ];
        LaunchPermit.LaunchParams memory params = _params();
        for (uint256 i = 0; i < trapping.length; i++) {
            params.creator = trapping[i];
            vm.prank(address(freshPad));
            vm.expectRevert(TokenFactory.InvalidParams.selector);
            fresh.createToken(params);
            assertEq(fresh.tokenCount(), 0);
        }

        // Clean creator launches through the same factory.
        params.creator = creator;
        vm.prank(address(freshPad));
        address token = fresh.createToken(params);
        assertTrue(token != address(0));
        assertEq(fresh.tokenCount(), 1);
        assertEq(TaxToken(token).creator(), creator);

        // Creator == platform is not blocked (pending CC policy).
        params.creator = platform;
        vm.prank(address(freshPad));
        address platformToken = fresh.createToken(params);
        assertTrue(platformToken != address(0));
        assertEq(fresh.tokenCount(), 2);
        assertEq(TaxToken(platformToken).creator(), platform);
    }

    // Pass 59: a verifier with no F1600 helper (the setUp mock has
    // no f1600Helper getter at all, like the precompile adapter)
    // caches f1600Helper == 0, so the kernel derivation must not
    // blacklist its nonce-1 CREATE address — that account is
    // unrelated — while creator == verifier itself still reverts.
    // Same for a verifier whose helper getter answers zero: the
    // gate is helper != 0, not merely the probe succeeding.
    function test_createTokenNoHelperVerifierKernelNotBlacklisted() public {
        assertEq(factory.permitContract(), address(permit));
        assertEq(factory.verifier(), address(permit.verifier()));
        assertEq(factory.f1600Helper(), address(0));

        LaunchPermit.LaunchParams memory params = _params();
        params.creator = address(permit.verifier());
        vm.prank(address(pad));
        vm.expectRevert(TokenFactory.InvalidParams.selector);
        factory.createToken(params);
        assertEq(factory.tokenCount(), 0);

        params.creator = VerifierKernels.kernelAddress(address(permit.verifier()), 1);
        vm.prank(address(pad));
        address token = factory.createToken(params);
        assertTrue(token != address(0));
        assertEq(factory.tokenCount(), 1);

        // Helper getter present but answering zero: still no kernel
        // blacklist, and the cached helper stays zero.
        FactoryMockRouteBVerifier zeroHelper = new FactoryMockRouteBVerifier(address(0));
        LaunchPermit zeroHelperPermit = new LaunchPermit(zeroHelper, keccak256(pk));
        (TokenFactory fresh, Launchpad freshPad) = _freshFactoryWithPad(zeroHelperPermit);
        fresh.setLaunchpad(address(freshPad));
        assertEq(fresh.permitContract(), address(zeroHelperPermit));
        assertEq(fresh.verifier(), address(zeroHelper));
        assertEq(fresh.f1600Helper(), address(0));
        params.creator = VerifierKernels.kernelAddress(address(zeroHelper), 1);
        vm.prank(address(freshPad));
        address zeroHelperToken = fresh.createToken(params);
        assertTrue(zeroHelperToken != address(0));
        assertEq(fresh.tokenCount(), 1);
    }
}
