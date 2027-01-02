// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {BondingCurve} from "../src/BondingCurve.sol";
import {TaxToken} from "../src/TaxToken.sol";

interface IERC20Like {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @dev Stand-in launch factory: only needs code at the address.
contract GradMockFactory {}

/// @dev Minimal WBNB: wrap native BNB 1:1, plain transfers.
contract MockWBNB {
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

/// @dev Minimal PancakeSwap V2 pair: mint() issues sqrt(amount0*amount1)
/// minus the 1000-wei minimum liquidity, like the real pair. Amounts are
/// balance minus reserves, and sync()/skim() mirror the real pair, so
/// donation behaviour at graduation is exercised faithfully.
contract MockPair {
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
        uint256 amount0 = IERC20Like(token0).balanceOf(address(this)) - reserve0;
        uint256 amount1 = IERC20Like(token1).balanceOf(address(this)) - reserve1;
        liquidity = _sqrt(amount0 * amount1) - 1000;
        totalSupply = liquidity + 1000;
        balanceOf[to] = liquidity;
        reserve0 = IERC20Like(token0).balanceOf(address(this));
        reserve1 = IERC20Like(token1).balanceOf(address(this));
    }

    function sync() external {
        reserve0 = IERC20Like(token0).balanceOf(address(this));
        reserve1 = IERC20Like(token1).balanceOf(address(this));
    }

    function skim(address to) external {
        uint256 amount0 = IERC20Like(token0).balanceOf(address(this)) - reserve0;
        uint256 amount1 = IERC20Like(token1).balanceOf(address(this)) - reserve1;
        // Real PancakePair.skim transfers BOTH tokens unconditionally,
        // zero amounts included (pass 53); conditional mocks hid the
        // pair-lock interaction that bricked seedPool.
        IERC20Like(token0).transfer(to, amount0);
        IERC20Like(token1).transfer(to, amount1);
    }

    /// @dev Test-only: pretend dust liquidity already exists.
    function seedDust() external {
        totalSupply = 1001;
        balanceOf[msg.sender] = 1;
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
contract MockPancakeFactory {
    mapping(address => mapping(address => address)) public getPair;

    function createPair(address tokenA, address tokenB) external returns (address pair) {
        require(getPair[tokenA][tokenB] == address(0), "pair exists");
        (address token0, address token1) = tokenA < tokenB ? (tokenA, tokenB) : (tokenB, tokenA);
        pair = address(new MockPair(token0, token1));
        getPair[tokenA][tokenB] = pair;
        getPair[tokenB][tokenA] = pair;
    }
}

contract GraduationTest is Test {
    uint256 internal constant SUPPLY = 1_000_000_000 ether;
    uint256 internal constant FOR_SALE = 800_000_000 ether;
    uint256 internal constant VIRTUAL_BNB = 10 ether;
    uint256 internal constant THRESHOLD = 20 ether;
    uint256 internal constant LP_RESERVE = SUPPLY - FOR_SALE;

    GradMockFactory internal factory;
    MockPancakeFactory internal pancakeFactory;
    MockWBNB internal wbnb;
    BondingCurve internal curve;
    TaxToken internal token;
    address internal creator = address(0xC0FFEE);
    address internal taxRecipient = address(0x7A7);
    address internal lpRecipient = address(0xdead);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);

    function setUp() public {
        factory = new GradMockFactory();
        pancakeFactory = new MockPancakeFactory();
        wbnb = new MockWBNB();
        curve = new BondingCurve(address(factory), VIRTUAL_BNB, FOR_SALE, THRESHOLD);
        token = new TaxToken(
            "Quantum Cat", "QCAT", SUPPLY, creator, address(curve), address(factory), taxRecipient
        );
        vm.prank(address(factory));
        curve.initialize(token, address(pancakeFactory), address(wbnb), lpRecipient);
        vm.deal(alice, 1_000 ether);
        vm.deal(bob, 1_000 ether);
    }

    function _graduate() internal {
        vm.prank(alice);
        curve.buy{value: THRESHOLD}(0);
        assertTrue(curve.graduated());
        assertEq(curve.realBnb(), THRESHOLD);
    }

    function test_seedPoolBeforeGraduationReverts() public {
        vm.expectRevert(BondingCurve.NotGraduated.selector);
        curve.seedPool();
        vm.prank(alice);
        curve.buy{value: 1 ether}(0);
        vm.expectRevert(BondingCurve.NotGraduated.selector);
        curve.seedPool();
    }

    function test_seedPoolCreatesPairSeedsAndLocksLp() public {
        _graduate();
        uint256 unsold = curve.reserveToken();
        uint256 taxBefore = token.balanceOf(taxRecipient);
        assertEq(token.balanceOf(address(curve)), LP_RESERVE + unsold);
        assertEq(token.pair(), address(0));

        // Permissionless: an unrelated account triggers graduation seeding.
        vm.prank(bob);
        (address pair, uint256 liquidity) = curve.seedPool();

        assertTrue(pair != address(0));
        assertEq(curve.pair(), pair);
        assertTrue(curve.poolSeeded());
        assertEq(curve.realBnb(), 0);
        // Pair registered on the token, so pair trades are taxed from now.
        assertEq(token.pair(), pair);
        // Seeding transfer is tax-exempt: pair got the exact LP reserve
        // and the tax recipient got nothing extra.
        assertEq(token.balanceOf(pair), LP_RESERVE);
        assertEq(token.balanceOf(taxRecipient), taxBefore);
        // All collected BNB wrapped into the pair; none left spendable.
        assertEq(wbnb.balanceOf(pair), THRESHOLD);
        assertEq(address(curve).balance, 0);
        // LP minted straight to the lock/burn recipient, never to curve.
        assertTrue(liquidity > 0);
        assertEq(MockPair(pair).balanceOf(lpRecipient), liquidity);
        assertEq(MockPair(pair).balanceOf(address(curve)), 0);
        // Unsold curve tokens stay locked in the curve.
        assertEq(token.balanceOf(address(curve)), unsold);
        // Pass 54: lpTokenReserve() no longer reports the seeded
        // reserve as curve-held, and the balance invariant
        // balance == lpTokenReserve() + reserveToken still holds.
        assertEq(curve.lpTokenReserve(), 0);
        assertEq(token.balanceOf(address(curve)), curve.lpTokenReserve() + curve.reserveToken());

        // Exactly once.
        vm.expectRevert(abi.encodeWithSelector(BondingCurve.PoolAlreadySeeded.selector, pair));
        curve.seedPool();
    }

    function test_seedPoolReusesPreCreatedEmptyPair() public {
        address preCreated = pancakeFactory.createPair(address(token), address(wbnb));
        _graduate();
        (address pair,) = curve.seedPool();
        assertEq(pair, preCreated);
        assertEq(token.balanceOf(pair), LP_RESERVE);
        assertEq(wbnb.balanceOf(pair), THRESHOLD);
    }

    function test_seedPoolRevertsOnPreSeededPairAndKeepsFunds() public {
        address preCreated = pancakeFactory.createPair(address(token), address(wbnb));
        MockPair(preCreated).seedDust();
        _graduate();

        vm.expectRevert(
            abi.encodeWithSelector(BondingCurve.PairAlreadySeeded.selector, preCreated)
        );
        curve.seedPool();

        // Nothing moved: funds stay in the curve rather than being donated
        // into a skewed pool. (Factory must pre-create the pair at launch
        // to close this griefing surface — see BondingCurve.seedPool.)
        assertFalse(curve.poolSeeded());
        assertEq(curve.realBnb(), THRESHOLD);
        assertEq(address(curve).balance, THRESHOLD);
        assertEq(token.balanceOf(preCreated), 0);
        assertEq(token.pair(), address(0));
    }

    function test_seedPoolSkimsUnsyncedWbnbDonation() public {
        // Factory path: pair pre-created + registered (pair lock on), so
        // only WBNB can be donated into it before graduation.
        address preCreated = pancakeFactory.createPair(address(token), address(wbnb));
        vm.prank(address(factory));
        token.setPair(preCreated);
        vm.startPrank(bob);
        wbnb.deposit{value: 5 ether}();
        wbnb.transfer(preCreated, 5 ether);
        vm.stopPrank();

        _graduate();
        (address pair,) = curve.seedPool();

        assertEq(pair, preCreated);
        // Donation skimmed to the LP recipient (burn), not counted by
        // mint: the pool opens at exactly the intended reserves.
        assertEq(wbnb.balanceOf(lpRecipient), 5 ether);
        assertEq(wbnb.balanceOf(pair), THRESHOLD);
        assertEq(token.balanceOf(pair), LP_RESERVE);
    }

    function test_seedPoolToleratesSyncedWbnbDonation() public {
        address preCreated = pancakeFactory.createPair(address(token), address(wbnb));
        vm.prank(address(factory));
        token.setPair(preCreated);
        vm.startPrank(bob);
        wbnb.deposit{value: 5 ether}();
        wbnb.transfer(preCreated, 5 ether);
        vm.stopPrank();
        // Synced donation is already in reserves and cannot be skimmed;
        // seeding must still succeed (donor-funded skew, no brick).
        MockPair(preCreated).sync();

        _graduate();
        (address pair, uint256 liquidity) = curve.seedPool();

        assertTrue(liquidity > 0);
        assertEq(wbnb.balanceOf(pair), THRESHOLD + 5 ether);
        assertEq(token.balanceOf(pair), LP_RESERVE);
        assertTrue(token.pairTradingEnabled());
    }

    function test_seedPoolRejectsLpRecipientIsPair() public {
        BondingCurve fresh = new BondingCurve(address(factory), VIRTUAL_BNB, FOR_SALE, THRESHOLD);
        TaxToken freshToken = new TaxToken(
            "Quantum Cat", "QCAT", SUPPLY, creator, address(fresh), address(factory), taxRecipient
        );
        address preCreated = pancakeFactory.createPair(address(freshToken), address(wbnb));
        vm.prank(address(factory));
        fresh.initialize(freshToken, address(pancakeFactory), address(wbnb), preCreated);

        vm.prank(alice);
        fresh.buy{value: THRESHOLD}(0);
        assertTrue(fresh.graduated());

        // LP minted to the pair itself would be drainable by anyone via
        // burn(); seeding fails closed and funds stay in the curve.
        vm.expectRevert(abi.encodeWithSelector(BondingCurve.PairMismatch.selector, preCreated));
        fresh.seedPool();
        assertFalse(fresh.poolSeeded());
        assertEq(fresh.realBnb(), THRESHOLD);
    }

    function test_initializeGraduationConfigValidation() public {
        BondingCurve fresh = new BondingCurve(address(factory), VIRTUAL_BNB, FOR_SALE, THRESHOLD);
        TaxToken freshToken = new TaxToken(
            "Quantum Cat", "QCAT", SUPPLY, creator, address(fresh), address(factory), taxRecipient
        );

        vm.expectRevert(BondingCurve.ZeroAddress.selector);
        vm.prank(address(factory));
        fresh.initialize(freshToken, address(pancakeFactory), address(wbnb), address(0));

        vm.expectRevert(abi.encodeWithSelector(BondingCurve.NotContract.selector, alice));
        vm.prank(address(factory));
        fresh.initialize(freshToken, alice, address(wbnb), lpRecipient);

        vm.expectRevert(abi.encodeWithSelector(BondingCurve.NotContract.selector, alice));
        vm.prank(address(factory));
        fresh.initialize(freshToken, address(pancakeFactory), alice, lpRecipient);

        vm.prank(address(factory));
        fresh.initialize(freshToken, address(pancakeFactory), address(wbnb), lpRecipient);
        assertEq(fresh.pancakeFactory(), address(pancakeFactory));
        assertEq(fresh.wbnb(), address(wbnb));
        assertEq(fresh.lpRecipient(), lpRecipient);
    }

    function test_setPairByCurveAllowedStrangerRejected() public {
        MockPair somePair = new MockPair(address(token), address(wbnb));
        vm.expectRevert(abi.encodeWithSelector(TaxToken.NotFactory.selector, alice));
        vm.prank(alice);
        token.setPair(address(somePair));

        vm.prank(address(curve));
        token.setPair(address(somePair));
        assertEq(token.pair(), address(somePair));
    }
}
