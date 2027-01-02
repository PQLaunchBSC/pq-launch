// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {ISigVerifier} from "../src/ISigVerifier.sol";
import {LaunchPermit} from "../src/LaunchPermit.sol";
import {Launchpad, ITokenFactory, ILaunchedToken} from "../src/Launchpad.sol";
import {TokenFactory} from "../src/TokenFactory.sol";
import {TaxToken} from "../src/TaxToken.sol";
import {BondingCurve} from "../src/BondingCurve.sol";
import {TaxDistributor, TaxDistributorDeployer} from "../src/TaxDistributor.sol";
import {RevenueTakeover} from "../src/RevenueTakeover.sol";
import {LaunchDeployer} from "../src/LaunchDeployer.sol";
import {Sstore2} from "../src/Sstore2.sol";
import {PrecompileVerifier} from "../src/PrecompileVerifier.sol";

/// @notice Security review pass 50: fuzz / boundary coverage for the
/// contracts pass 49 did not randomize — LaunchPermit, Launchpad,
/// TokenFactory, Sstore2 and PrecompileVerifier — at the production
/// parameters CC fixed (virtual reserve 5 BNB, graduation 16 BNB, 85%
/// of supply for sale, 1% buy / 1% sell tax, 70/30 creator/platform
/// split, 35%-of-supply takeover bar). The mock verifier convention is
/// the unit suites': a signature is valid iff it equals the digest, so
/// tampering with any digest-bound field invalidates it; the real
/// ML-DSA-65 verifier is covered by LaunchPermitE2E.t.sol.

/// @dev Stand-in that only needs code at the address.
contract Pass50Bare {}

contract Pass50MockVerifier is ISigVerifier {
    function setKey(bytes calldata key) external pure returns (bytes memory) {
        return key;
    }

    function verify(bytes calldata, bytes32 hash, bytes calldata signature)
        external
        pure
        returns (bytes4)
    {
        return keccak256(signature) == keccak256(abi.encodePacked(hash))
            ? ISigVerifier.verify.selector
            : bytes4(0xffffffff);
    }
}

/// @dev Verifier with selectable failure modes (pass 50): wrong selector,
/// revert, and malformed returndata shapes.
contract Pass50ModeVerifier is ISigVerifier {
    uint256 public mode;
    bytes4 public wrongSelector;

    function setMode(uint256 mode_, bytes4 wrongSelector_) external {
        mode = mode_;
        wrongSelector = wrongSelector_;
    }

    function setKey(bytes calldata key) external pure returns (bytes memory) {
        return key;
    }

    function verify(bytes calldata, bytes32, bytes calldata) external view returns (bytes4) {
        uint256 m = mode;
        bytes4 sel = ISigVerifier.verify.selector;
        if (m == 0) return wrongSelector;
        if (m == 1) revert("verifier boom");
        assembly ("memory-safe") {
            switch m
            case 2 {
                // 2-byte returndata
                mstore(0, shl(240, 0x1234))
                return(0, 2)
            }
            case 3 {
                // 64-byte returndata: selector word + trailing word
                mstore(0, sel)
                mstore(32, 0xdeadbeef)
                return(0, 64)
            }
            case 4 {
                // 32-byte word: selector + nonzero trailing bytes
                mstore(0, or(sel, 0x1234))
                return(0, 32)
            }
            case 5 {
                // 4-byte returndata exactly
                mstore(0, sel)
                return(0, 4)
            }
            case 6 {
                return(0, 0)
            }
        }
        return sel;
    }
}

/// @dev Consumer that tries to re-consume the same permit from inside
/// the verifier call (pass 50 CEI check). ISigVerifier.verify is
/// `view`, so LaunchPermit reaches the verifier by STATICCALL and no
/// state-changing reentry can succeed from inside verification; the
/// attack therefore only reads and reports, writing nothing.
contract Pass50ReentrantConsumer {
    LaunchPermit public immutable permitContract;
    bytes internal _pk;
    LaunchPermit.Permit internal _permit;
    bytes internal _sig;

    constructor(LaunchPermit permitContract_) {
        permitContract = permitContract_;
    }

    function arm(bytes calldata pk, LaunchPermit.Permit calldata permit_, bytes calldata sig)
        external
    {
        _pk = pk;
        _permit = permit_;
        _sig = sig;
    }

    function attack() external returns (bool innerOk, bool usedDuring) {
        usedDuring = permitContract.nonceUsed(_permit.launcher, _permit.nonce);
        try permitContract.consumePermit(_pk, _permit, _sig) {
            innerOk = true;
        } catch {
            innerOk = false;
        }
    }
}

/// @dev Deliberately does not inherit ISigVerifier: its verify is
/// non-view in its own ABI, but LaunchPermit still calls it through
/// the view interface (STATICCALL). It returns the success selector
/// only if the reentrant consume failed AND the nonce already read
/// as used during verification, so outer success proves both.
contract Pass50ReentrantVerifier {
    Pass50ReentrantConsumer public consumer;

    function setConsumer(Pass50ReentrantConsumer consumer_) external {
        consumer = consumer_;
    }

    function setKey(bytes calldata key) external pure returns (bytes memory) {
        return key;
    }

    function verify(bytes calldata, bytes32 hash, bytes calldata signature)
        external
        returns (bytes4)
    {
        (bool innerOk, bool usedDuring) = consumer.attack();
        bool sigOk = keccak256(signature) == keccak256(abi.encodePacked(hash));
        return sigOk && !innerOk && usedDuring
            ? ISigVerifier.verify.selector
            : bytes4(0xffffffff);
    }
}

contract LaunchPermitFuzzTest is Test {
    uint256 internal constant T0 = 1_800_000_000;

    LaunchPermit internal permit;
    bytes internal pk = hex"aabbcc";
    address internal launcher = address(0xa11ce);

    function setUp() public {
        permit = new LaunchPermit(new Pass50MockVerifier(), keccak256(pk));
        vm.warp(T0);
    }

    function _params() internal view returns (LaunchPermit.LaunchParams memory) {
        return LaunchPermit.LaunchParams({
            name: "Quantum Cat",
            symbol: "QCAT",
            totalSupply: 1_000_000_000 ether,
            creator: launcher,
            metadataHash: keccak256("ipfs://example")
        });
    }

    function _permit(uint256 nonce, uint256 expiry)
        internal
        view
        returns (LaunchPermit.Permit memory)
    {
        return LaunchPermit.Permit({
            launcher: launcher,
            launchParamsHash: permit.hashLaunchParams(_params()),
            nonce: nonce,
            expiry: expiry
        });
    }

    function _sig(LaunchPermit.Permit memory p) internal view returns (bytes memory) {
        return abi.encodePacked(permit.permitDigest(p));
    }

    /// @dev Memory struct assignment aliases; copy field by field.
    function _copy(LaunchPermit.Permit memory p)
        internal
        pure
        returns (LaunchPermit.Permit memory)
    {
        return LaunchPermit.Permit({
            launcher: p.launcher,
            launchParamsHash: p.launchParamsHash,
            nonce: p.nonce,
            expiry: p.expiry
        });
    }

    /// Expiry is inclusive: a permit is consumable at exactly `expiry`
    /// and dead one second later, over the whole boundary neighbourhood.
    function testFuzz_expiryBoundary(uint256 delta, bool afterExpiry) public {
        delta = bound(delta, 0, 10 days);
        uint256 expiry = T0 + delta;
        LaunchPermit.Permit memory p = _permit(7, expiry);
        bytes memory sig = _sig(p);
        vm.warp(afterExpiry ? expiry + 1 : expiry);
        vm.prank(launcher);
        if (afterExpiry) {
            vm.expectRevert(
                abi.encodeWithSelector(LaunchPermit.PermitExpired.selector, expiry, expiry + 1)
            );
            permit.consumePermit(pk, p, sig);
            assertFalse(permit.nonceUsed(launcher, 7));
        } else {
            permit.consumePermit(pk, p, sig);
            assertTrue(permit.nonceUsed(launcher, 7));
        }
    }

    /// Tampering with any single permit field invalidates the signature
    /// (or the caller/expiry gate) and never burns the nonce: the
    /// original permit still consumes afterwards.
    function testFuzz_tamperEachField(uint8 kind, uint256 mutation) public {
        LaunchPermit.Permit memory p = _permit(11, T0 + 1 days);
        bytes memory sig = _sig(p);
        LaunchPermit.Permit memory q = _copy(p);
        address caller = launcher;
        uint256 k = kind % 4;
        if (k == 0) {
            q.launcher = address(uint160(launcher) ^ uint160(bound(mutation, 1, type(uint160).max)));
            caller = q.launcher; // pass the caller gate, fail the signature
        } else if (k == 1) {
            q.launchParamsHash = bytes32(uint256(p.launchParamsHash) ^ bound(mutation, 1, type(uint256).max));
        } else if (k == 2) {
            q.nonce = p.nonce ^ bound(mutation, 1, type(uint256).max);
        } else {
            q.expiry = p.expiry + bound(mutation, 1, 365 days);
        }
        vm.prank(caller);
        vm.expectRevert(LaunchPermit.InvalidSignature.selector);
        permit.consumePermit(pk, q, sig);
        assertFalse(permit.nonceUsed(launcher, 11));
        if (k == 0) assertFalse(permit.nonceUsed(q.launcher, 11));
        if (k == 2) assertFalse(permit.nonceUsed(launcher, q.nonce));

        vm.prank(launcher);
        permit.consumePermit(pk, p, sig);
        assertTrue(permit.nonceUsed(launcher, 11));
    }

    /// Nonces are scoped per launcher, and a burned (launcher, nonce)
    /// stays burned for every parameter set and expiry: replay with a
    /// fresh, validly signed permit over the same nonce still reverts.
    function testFuzz_nonceIsolationAndReplay(address other, uint256 nonce) public {
        vm.assume(other != address(0) && other != launcher);
        LaunchPermit.Permit memory p = _permit(nonce, T0 + 1 days);
        bytes memory sig = _sig(p);
        vm.prank(launcher);
        permit.consumePermit(pk, p, sig);

        // Same nonce, different launcher: independent.
        LaunchPermit.Permit memory q = _copy(p);
        q.launcher = other;
        bytes memory qSig = _sig(q);
        vm.prank(other);
        permit.consumePermit(pk, q, qSig);
        assertTrue(permit.nonceUsed(other, nonce));

        // Replay, byte-identical.
        vm.prank(launcher);
        vm.expectRevert(
            abi.encodeWithSelector(LaunchPermit.NonceAlreadyUsed.selector, launcher, nonce)
        );
        permit.consumePermit(pk, p, sig);

        // Same nonce, different params hash and expiry, valid signature.
        LaunchPermit.Permit memory r = _copy(p);
        r.launchParamsHash = keccak256("different params");
        r.expiry = T0 + 2 days;
        bytes memory rSig = _sig(r);
        vm.prank(launcher);
        vm.expectRevert(
            abi.encodeWithSelector(LaunchPermit.NonceAlreadyUsed.selector, launcher, nonce)
        );
        permit.consumePermit(pk, r, rSig);
    }

    /// Any authority key blob whose hash is not the pin is refused
    /// before verification, whatever its length, and burns nothing.
    function testFuzz_wrongAuthorityKey(uint256 seed, uint256 len) public {
        len = bound(len, 0, 512);
        bytes memory wrong = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            wrong[i] = bytes1(uint8(seed >> (8 * (i % 32))));
        }
        vm.assume(keccak256(wrong) != keccak256(pk));
        LaunchPermit.Permit memory p = _permit(13, T0 + 1 days);
        bytes memory sig = _sig(p);
        vm.prank(launcher);
        vm.expectRevert(
            abi.encodeWithSelector(LaunchPermit.WrongAuthorityKey.selector, keccak256(wrong))
        );
        permit.consumePermit(wrong, p, sig);
        assertFalse(permit.nonceUsed(launcher, 13));
    }

    /// The params hash binds every field (including name/symbol
    /// boundary shifts) and the digest binds chain, deployment and
    /// every permit field.
    function testFuzz_hashAndDigestBinding(uint8 kind, uint256 mutation) public {
        LaunchPermit.LaunchParams memory base = _params();
        bytes32 baseHash = permit.hashLaunchParams(base);
        LaunchPermit.LaunchParams memory q = LaunchPermit.LaunchParams({
            name: base.name,
            symbol: base.symbol,
            totalSupply: base.totalSupply,
            creator: base.creator,
            metadataHash: base.metadataHash
        });
        uint256 k = kind % 6;
        if (k == 0) q.name = string.concat(base.name, "x");
        else if (k == 1) q.symbol = string.concat(base.symbol, "x");
        else if (k == 2) q.totalSupply = base.totalSupply ^ bound(mutation, 1, type(uint256).max);
        else if (k == 3) {
            q.creator = address(uint160(base.creator) ^ uint160(bound(mutation, 1, type(uint160).max)));
        } else if (k == 4) {
            q.metadataHash = bytes32(uint256(base.metadataHash) ^ bound(mutation, 1, type(uint256).max));
        } else {
            // Boundary shift: ("Quantum Cat","QCAT") vs moving one byte.
            q.name = "Quantum Ca";
            q.symbol = "tQCAT";
        }
        assertTrue(permit.hashLaunchParams(q) != baseHash);

        LaunchPermit.Permit memory p = _permit(17, T0 + 1 days);
        bytes32 digest = permit.permitDigest(p);
        LaunchPermit.Permit memory r = _copy(p);
        if (k == 0) r.launcher = address(uint160(p.launcher) ^ 1);
        else if (k == 1) r.launchParamsHash = bytes32(uint256(p.launchParamsHash) ^ 1);
        else if (k == 2) r.nonce = p.nonce ^ 1;
        else if (k == 3) r.expiry = p.expiry ^ 1;
        else if (k == 4) {
            vm.chainId(bound(mutation, 1, 1_000_000));
            if (block.chainid == 31337) vm.chainId(56);
            assertTrue(permit.permitDigest(p) != digest);
            return;
        } else {
            LaunchPermit other = new LaunchPermit(new Pass50MockVerifier(), keccak256(pk));
            assertTrue(other.permitDigest(p) != digest);
            return;
        }
        assertTrue(permit.permitDigest(r) != digest);
    }

    /// Verifier failure modes all fail closed without burning the
    /// nonce: wrong selector (any value), revert, empty / short /
    /// exactly-4-byte returndata, and a selector word with nonzero
    /// trailing bytes. Extra trailing words after a clean selector
    /// word are ignored by the ABI decoder — the verifier did return
    /// its success word, so that case consumes (assessed, pass 50).
    function testFuzz_verifierFailureModes(uint256 modeRaw, bytes4 wrongSelector) public {
        uint256 mode = modeRaw % 7;
        vm.assume(wrongSelector != ISigVerifier.verify.selector);
        Pass50ModeVerifier verifier = new Pass50ModeVerifier();
        verifier.setMode(mode, wrongSelector);
        LaunchPermit p50 = new LaunchPermit(ISigVerifier(address(verifier)), keccak256(pk));
        LaunchPermit.Permit memory p = LaunchPermit.Permit({
            launcher: launcher,
            launchParamsHash: keccak256("params"),
            nonce: 19,
            expiry: T0 + 1 days
        });
        vm.prank(launcher);
        (bool ok,) = address(p50).call(abi.encodeCall(LaunchPermit.consumePermit, (pk, p, bytes("sig"))));
        if (mode == 3) {
            assertTrue(ok);
            assertTrue(p50.nonceUsed(launcher, 19));
        } else {
            assertFalse(ok);
            assertFalse(p50.nonceUsed(launcher, 19));
        }
    }

    /// The nonce is marked before the verifier call, and verify is
    /// reached by STATICCALL: a consumer re-entering consumePermit
    /// for the same permit from inside verification cannot succeed,
    /// already observes the nonce as used, and the outer consume
    /// still succeeds exactly once.
    function test_reentrantConsumerSeesNonceUsed() public {
        Pass50ReentrantVerifier verifier = new Pass50ReentrantVerifier();
        LaunchPermit p50 = new LaunchPermit(ISigVerifier(address(verifier)), keccak256(pk));
        Pass50ReentrantConsumer consumer = new Pass50ReentrantConsumer(p50);
        verifier.setConsumer(consumer);
        p50.setConsumer(address(consumer));

        LaunchPermit.Permit memory p = LaunchPermit.Permit({
            launcher: launcher,
            launchParamsHash: keccak256("params"),
            nonce: 23,
            expiry: T0 + 1 days
        });
        bytes memory sig = abi.encodePacked(p50.permitDigest(p));
        consumer.arm(pk, p, sig);

        // Outer success is only possible if the inner re-consume
        // failed while the nonce already read as used (see verifier).
        vm.prank(launcher);
        p50.consumePermit(pk, p, sig);
        assertTrue(p50.nonceUsed(launcher, 23));
    }
}

contract Pass50MockToken is ILaunchedToken {
    string private _name;
    string private _symbol;
    uint256 private _totalSupply;

    constructor(string memory name_, string memory symbol_, uint256 totalSupply_) {
        _name = name_;
        _symbol = symbol_;
        _totalSupply = totalSupply_;
    }

    function name() external view returns (string memory) {
        return _name;
    }

    function symbol() external view returns (string memory) {
        return _symbol;
    }

    function totalSupply() external view returns (uint256) {
        return _totalSupply;
    }
}

contract Pass50MockFactory is ITokenFactory {
    function createToken(LaunchPermit.LaunchParams calldata params) external returns (address) {
        return address(new Pass50MockToken(params.name, params.symbol, params.totalSupply));
    }
}

contract LaunchpadFuzzTest is Test {
    uint256 internal constant T0 = 1_800_000_000;

    LaunchPermit internal permit;
    Launchpad internal pad;
    bytes internal pk = hex"aabbcc";
    address internal launcher = address(0xa11ce);

    function setUp() public {
        permit = new LaunchPermit(new Pass50MockVerifier(), keccak256(pk));
        pad = new Launchpad(permit, new Pass50MockFactory());
        permit.setConsumer(address(pad));
        vm.warp(T0);
    }

    /// @dev Memory struct assignment aliases; copy field by field.
    function _copy(LaunchPermit.Permit memory p)
        internal
        pure
        returns (LaunchPermit.Permit memory)
    {
        return LaunchPermit.Permit({
            launcher: p.launcher,
            launchParamsHash: p.launchParamsHash,
            nonce: p.nonce,
            expiry: p.expiry
        });
    }

    function _stringOfLen(uint256 len) internal pure returns (string memory) {
        bytes memory b = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            b[i] = "A";
        }
        return string(b);
    }

    /// Launchpad parameter bounds classify exactly: name 1..256 bytes,
    /// symbol 1..64 bytes, supply MIN_TOTAL_SUPPLY..1e30 (pass 54
    /// raised the floor from 2: dust curves can never graduate).
    /// Rejected params burn no nonce and record no token; accepted
    /// params launch atomically.
    function testFuzz_paramBoundsClassification(
        uint256 nameLen,
        uint256 symbolLen,
        uint256 supplyRaw,
        uint8 supplyKind
    ) public {
        nameLen = bound(nameLen, 0, 300);
        symbolLen = bound(symbolLen, 0, 80);
        uint256 supply;
        uint256 sk = supplyKind % 3;
        if (sk == 0) {
            supply = bound(supplyRaw, pad.MIN_TOTAL_SUPPLY() - 3, pad.MIN_TOTAL_SUPPLY() + 3);
        } else if (sk == 1) supply = bound(supplyRaw, 1e30 - 2, 1e30 + 2);
        else supply = bound(supplyRaw, 0, 1e30);

        LaunchPermit.LaunchParams memory params = LaunchPermit.LaunchParams({
            name: _stringOfLen(nameLen),
            symbol: _stringOfLen(symbolLen),
            totalSupply: supply,
            creator: launcher,
            metadataHash: bytes32(uint256(1))
        });
        LaunchPermit.Permit memory p = LaunchPermit.Permit({
            launcher: launcher,
            launchParamsHash: permit.hashLaunchParams(params),
            nonce: 29,
            expiry: T0 + 1 days
        });
        bytes memory sig = abi.encodePacked(permit.permitDigest(p));
        bool valid = nameLen >= 1 && nameLen <= 256 && symbolLen >= 1 && symbolLen <= 64
            && supply >= pad.MIN_TOTAL_SUPPLY() && supply <= 1e30;
        vm.prank(launcher);
        if (valid) {
            address token = pad.launch(pk, params, p, sig);
            assertTrue(token != address(0));
            assertEq(pad.tokenOf(p.launchParamsHash), token);
            assertTrue(pad.isLaunchedToken(token));
            assertTrue(permit.nonceUsed(launcher, 29));
        } else {
            vm.expectRevert(Launchpad.InvalidParams.selector);
            pad.launch(pk, params, p, sig);
            assertEq(pad.tokenOf(p.launchParamsHash), address(0));
            assertFalse(permit.nonceUsed(launcher, 29));
        }
    }

    /// Caller / creator / launcher binding and the params-hash gate:
    /// each mismatch reverts with its own error, burns nothing, and
    /// the correctly bound launch still succeeds on the same nonce.
    function testFuzz_callerBinding(uint8 kind, address stranger) public {
        vm.assume(stranger != address(0) && stranger != launcher && stranger != address(pad));
        LaunchPermit.LaunchParams memory params = LaunchPermit.LaunchParams({
            name: "Quantum Cat",
            symbol: "QCAT",
            totalSupply: 1_000_000 ether,
            creator: launcher,
            metadataHash: bytes32(uint256(2))
        });
        LaunchPermit.Permit memory p = LaunchPermit.Permit({
            launcher: launcher,
            launchParamsHash: permit.hashLaunchParams(params),
            nonce: 31,
            expiry: T0 + 1 days
        });
        uint256 k = kind % 3;
        if (k == 0) {
            bytes memory sig = abi.encodePacked(permit.permitDigest(p));
            vm.prank(stranger);
            vm.expectRevert(
                abi.encodeWithSelector(Launchpad.NotCreator.selector, stranger, launcher)
            );
            pad.launch(pk, params, p, sig);
        } else if (k == 1) {
            // Caller is the creator, but the permit names someone else.
            LaunchPermit.Permit memory q = _copy(p);
            q.launcher = stranger;
            bytes memory sig = abi.encodePacked(permit.permitDigest(q));
            vm.prank(launcher);
            vm.expectRevert(
                abi.encodeWithSelector(
                    Launchpad.CreatorLauncherMismatch.selector, launcher, stranger
                )
            );
            pad.launch(pk, params, q, sig);
        } else {
            LaunchPermit.Permit memory q = _copy(p);
            q.launchParamsHash = bytes32(uint256(p.launchParamsHash) ^ 1);
            bytes memory sig = abi.encodePacked(permit.permitDigest(q));
            vm.prank(launcher);
            vm.expectRevert(
                abi.encodeWithSelector(
                    Launchpad.ParamsHashMismatch.selector,
                    p.launchParamsHash,
                    q.launchParamsHash
                )
            );
            pad.launch(pk, params, q, sig);
        }
        assertFalse(permit.nonceUsed(launcher, 31));

        bytes memory goodSig = abi.encodePacked(permit.permitDigest(p));
        vm.prank(launcher);
        address token = pad.launch(pk, params, p, goodSig);
        assertTrue(pad.isLaunchedToken(token));
        assertTrue(permit.nonceUsed(launcher, 31));
    }
}

/// @dev Minimal WBNB for the factory graduation fuzz.
contract Pass50WBNB {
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

interface IPass50Erc20 {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @dev Minimal PancakeSwap V2 pair: first mint is sqrt(amount0*amount1)
/// minus the 1000-wei minimum liquidity, like the real pair.
contract Pass50Pair {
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
        uint256 amount0 = IPass50Erc20(token0).balanceOf(address(this)) - reserve0;
        uint256 amount1 = IPass50Erc20(token1).balanceOf(address(this)) - reserve1;
        liquidity = _sqrt(amount0 * amount1) - 1000;
        totalSupply = liquidity + 1000;
        balanceOf[to] = liquidity;
        reserve0 = IPass50Erc20(token0).balanceOf(address(this));
        reserve1 = IPass50Erc20(token1).balanceOf(address(this));
    }

    function skim(address to) external {
        uint256 amount0 = IPass50Erc20(token0).balanceOf(address(this)) - reserve0;
        uint256 amount1 = IPass50Erc20(token1).balanceOf(address(this)) - reserve1;
        // Real PancakePair.skim transfers BOTH tokens unconditionally,
        // zero amounts included (pass 53); conditional mocks hid the
        // pair-lock interaction that bricked seedPool.
        IPass50Erc20(token0).transfer(to, amount0);
        IPass50Erc20(token1).transfer(to, amount1);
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

contract Pass50PancakeFactory {
    mapping(address => mapping(address => address)) public getPair;

    function createPair(address tokenA, address tokenB) external returns (address pair) {
        require(getPair[tokenA][tokenB] == address(0), "pair exists");
        (address token0, address token1) = tokenA < tokenB ? (tokenA, tokenB) : (tokenB, tokenA);
        pair = address(new Pass50Pair(token0, token1));
        getPair[tokenA][tokenB] = pair;
        getPair[tokenB][tokenA] = pair;
    }
}

contract TokenFactoryFuzzTest is Test {
    uint256 internal constant T0 = 1_800_000_000;
    // Production parameters CC fixed.
    uint256 internal constant VIRTUAL_BNB = 5 ether;
    uint256 internal constant THRESHOLD = 16 ether;
    uint256 internal constant FOR_SALE_BPS = 8_500;
    uint256 internal constant CREATOR_SHARE_BPS = 7_000;

    Pass50PancakeFactory internal pancakeFactory;
    Pass50WBNB internal wbnb;
    Pass50MockVerifier internal verifier;
    LaunchPermit internal permit;
    RevenueTakeover internal takeover;
    TaxDistributorDeployer internal distributorDeployer;
    LaunchDeployer internal launchDeployer;
    TokenFactory internal factory;
    Launchpad internal pad;
    bytes internal pk = hex"aabbcc";
    address internal creator = address(0xC0FFEE);
    address internal platform = address(0x91A7);
    address internal lpRecipient = address(0xdead);
    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);

    function setUp() public {
        pancakeFactory = new Pass50PancakeFactory();
        wbnb = new Pass50WBNB();
        verifier = new Pass50MockVerifier();
        permit = new LaunchPermit(verifier, keccak256(pk));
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
        vm.warp(T0);
        vm.deal(alice, 1_000 ether);
        vm.deal(bob, 1_000 ether);
    }

    function _params(uint256 supply) internal view returns (LaunchPermit.LaunchParams memory) {
        return LaunchPermit.LaunchParams({
            name: "Quantum Cat",
            symbol: "QCAT",
            totalSupply: supply,
            creator: creator,
            metadataHash: keccak256("ipfs://example")
        });
    }

    function _launch(uint256 supply, uint256 nonce) internal returns (address token) {
        LaunchPermit.LaunchParams memory params = _params(supply);
        LaunchPermit.Permit memory p = LaunchPermit.Permit({
            launcher: creator,
            launchParamsHash: permit.hashLaunchParams(params),
            nonce: nonce,
            expiry: T0 + 1 days
        });
        bytes memory sig = abi.encodePacked(permit.permitDigest(p));
        vm.prank(creator);
        token = pad.launch(pk, params, p, sig);
    }

    /// Production wiring over the whole supply space: tokensForSale is
    /// exactly floor(supply * 8500 / 10000), the LP reserve is the
    /// remainder, and distributor / curve / pair all carry the fixed
    /// parameters. The whole supply starts on the curve.
    function testFuzz_productionWiring(uint256 supply) public {
        // Pass 54: launchable range starts at MIN_TOTAL_SUPPLY.
        supply = bound(supply, factory.MIN_TOTAL_SUPPLY(), 1e30);
        address tokenAddr = _launch(supply, 37);
        TaxToken token = TaxToken(tokenAddr);
        BondingCurve curve = BondingCurve(factory.curveOf(tokenAddr));
        TaxDistributor distributor = TaxDistributor(factory.distributorOf(tokenAddr));
        address pair = factory.pairOf(tokenAddr);

        uint256 expectedForSale = supply * FOR_SALE_BPS / 10_000;
        assertEq(curve.tokensForSale(), expectedForSale);
        assertEq(curve.lpTokenReserve(), supply - expectedForSale);
        assertGt(curve.lpTokenReserve(), 0);
        assertEq(curve.virtualBnbReserve(), VIRTUAL_BNB);
        assertEq(curve.graduationThreshold(), THRESHOLD);
        assertEq(token.totalSupply(), supply);
        assertEq(token.balanceOf(address(curve)), supply);
        assertEq(distributor.creator(), creator);
        assertEq(distributor.platform(), platform);
        assertEq(distributor.creatorShareBps(), CREATOR_SHARE_BPS);
        assertEq(distributor.creatorBeneficiary(), creator);
        assertEq(distributor.takeover(), address(takeover));
        assertTrue(
            (Pass50Pair(pair).token0() == tokenAddr && Pass50Pair(pair).token1() == address(wbnb))
                || (Pass50Pair(pair).token0() == address(wbnb)
                    && Pass50Pair(pair).token1() == tokenAddr)
        );
        assertEq(Pass50Pair(pair).totalSupply(), 0);
        assertEq(factory.tokenCount(), 1);
        assertEq(pad.tokenOf(permit.hashLaunchParams(_params(supply))), tokenAddr);
        assertTrue(pad.isLaunchedToken(tokenAddr));
    }

    /// Small-supply edge (pass 54): below MIN_TOTAL_SUPPLY a curve's
    /// buy quotes can floor to zero before graduation (supply 3 =
    /// 2 token-wei for sale at 85%), trapping buyer BNB — refused
    /// without burning the permit, in both the Launchpad and the
    /// factory. From the floor up, launches carry the exact 85%
    /// for-sale share and a non-zero LP reserve.
    function test_smallSupplySweep() public {
        uint256 floor = factory.MIN_TOTAL_SUPPLY();
        assertEq(floor, pad.MIN_TOTAL_SUPPLY());
        LaunchPermit.LaunchParams memory dust = _params(floor - 1);
        LaunchPermit.Permit memory p = LaunchPermit.Permit({
            launcher: creator,
            launchParamsHash: permit.hashLaunchParams(dust),
            nonce: 41,
            expiry: T0 + 1 days
        });
        bytes memory sig = abi.encodePacked(permit.permitDigest(p));
        vm.prank(creator);
        vm.expectRevert(Launchpad.InvalidParams.selector);
        pad.launch(pk, dust, p, sig);
        assertFalse(permit.nonceUsed(creator, 41));
        assertEq(factory.tokenCount(), 0);
        // Direct factory path refuses the same supply (and the old
        // dust values) without the Launchpad in between.
        vm.prank(address(pad));
        vm.expectRevert(TokenFactory.InvalidParams.selector);
        factory.createToken(dust);
        vm.prank(address(pad));
        vm.expectRevert(TokenFactory.InvalidParams.selector);
        factory.createToken(_params(3));
        assertEq(factory.tokenCount(), 0);

        for (uint256 i = 0; i < 18; i++) {
            uint256 supply = floor + i;
            address tokenAddr = _launch(supply, 100 + i);
            BondingCurve curve = BondingCurve(factory.curveOf(tokenAddr));
            assertEq(curve.tokensForSale(), supply * FOR_SALE_BPS / 10_000);
            assertGe(curve.tokensForSale(), 2);
            assertEq(curve.lpTokenReserve(), supply - curve.tokensForSale());
            assertGt(curve.lpTokenReserve(), 0);
        }
        assertEq(factory.tokenCount(), 18);
    }

    /// Constructor parameter classification over the whole config
    /// space, with the exact valid edges pinned separately below.
    function testFuzz_constructorClassification(
        uint256 creatorShareBps,
        uint256 tokensForSaleBps,
        uint256 virtualBnb,
        uint256 threshold
    ) public {
        creatorShareBps = bound(creatorShareBps, 0, 20_000);
        tokensForSaleBps = bound(tokensForSaleBps, 0, 20_000);
        virtualBnb = bound(virtualBnb, 0, 2_000_000 ether);
        threshold = bound(threshold, 0, 2_000_000 ether);
        bool valid = creatorShareBps <= 10_000 && tokensForSaleBps >= 1
            && tokensForSaleBps <= 9_999 && virtualBnb >= 1 && virtualBnb <= 1_000_000 ether
            && threshold >= 1 && threshold <= 1_000_000 ether;
        if (valid) {
            TokenFactory f = new TokenFactory(
                platform,
                creatorShareBps,
                virtualBnb,
                threshold,
                tokensForSaleBps,
                address(pancakeFactory),
                address(wbnb),
                lpRecipient,
                address(takeover),
                address(distributorDeployer),
                address(launchDeployer)
            );
            assertEq(f.creatorShareBps(), creatorShareBps);
            assertEq(f.tokensForSaleBps(), tokensForSaleBps);
        } else {
            vm.expectRevert(TokenFactory.InvalidParams.selector);
            new TokenFactory(
                platform,
                creatorShareBps,
                virtualBnb,
                threshold,
                tokensForSaleBps,
                address(pancakeFactory),
                address(wbnb),
                lpRecipient,
                address(takeover),
                address(distributorDeployer),
                address(launchDeployer)
            );
        }
    }

    function test_constructorExactBoundaries() public {
        // Valid edges.
        new TokenFactory(
            platform, 10_000, 1, 1, 1, address(pancakeFactory), address(wbnb), lpRecipient,
            address(takeover), address(distributorDeployer), address(launchDeployer)
        );
        new TokenFactory(
            platform, 0, 1_000_000 ether, 1_000_000 ether, 9_999, address(pancakeFactory),
            address(wbnb), lpRecipient, address(takeover), address(distributorDeployer), address(launchDeployer)
        );
        // One step past each edge.
        uint256[6] memory shares = [uint256(10_001), 7_000, 7_000, 7_000, 7_000, 7_000];
        uint256[6] memory virtuals =
            [uint256(5 ether), 0, 1_000_000 ether + 1, 5 ether, 5 ether, 5 ether];
        uint256[6] memory thresholds =
            [uint256(16 ether), 16 ether, 16 ether, 0, 1_000_000 ether + 1, 16 ether];
        uint256[6] memory forSales = [uint256(8_500), 8_500, 8_500, 8_500, 8_500, 10_000];
        for (uint256 i = 0; i < 6; i++) {
            vm.expectRevert(TokenFactory.InvalidParams.selector);
            new TokenFactory(
                platform,
                shares[i],
                virtuals[i],
                thresholds[i],
                forSales[i],
                address(pancakeFactory),
                address(wbnb),
                lpRecipient,
                address(takeover),
                address(distributorDeployer),
                address(launchDeployer)
            );
        }
        // Pass 53: chain system contracts / precompiles may not be
        // platform or LP recipient (no rescue path for the 30%/LP).
        address[4] memory chainSystem =
            [address(0x1000), address(0x2000), address(0x01), address(0x71)];
        for (uint256 i = 0; i < chainSystem.length; i++) {
            vm.expectRevert(TokenFactory.InvalidParams.selector);
            new TokenFactory(
                chainSystem[i], 7_000, 5 ether, 16 ether, 8_500, address(pancakeFactory),
                address(wbnb), lpRecipient, address(takeover), address(distributorDeployer),
                address(launchDeployer)
            );
            vm.expectRevert(TokenFactory.InvalidParams.selector);
            new TokenFactory(
                platform, 7_000, 5 ether, 16 ether, 8_500, address(pancakeFactory),
                address(wbnb), chainSystem[i], address(takeover), address(distributorDeployer),
                address(launchDeployer)
            );
        }
    }

    /// Graduation + pool seeding at production parameters over supply
    /// and overshoot: the graduating buy refunds exactly the overshoot
    /// past 16 BNB, seeding moves exactly the LP reserve and 16 BNB
    /// of WBNB into the pre-created pair, LP lands with the burn
    /// recipient, and seeding is exactly-once.
    function testFuzz_graduationSeeding(uint256 supply, uint256 overshoot) public {
        supply = bound(supply, 1_000_000 ether, 1e30);
        overshoot = bound(overshoot, 0, 20 ether);
        address tokenAddr = _launch(supply, 43);
        TaxToken token = TaxToken(tokenAddr);
        BondingCurve curve = BondingCurve(factory.curveOf(tokenAddr));
        address pair = factory.pairOf(tokenAddr);
        uint256 lpReserve = curve.lpTokenReserve();

        vm.expectRevert(BondingCurve.NotGraduated.selector);
        curve.seedPool();

        uint256 aliceBefore = alice.balance;
        vm.prank(alice);
        curve.buy{value: THRESHOLD + overshoot}(0);
        assertEq(alice.balance, aliceBefore - THRESHOLD);
        assertTrue(curve.graduated());
        assertEq(curve.realBnb(), THRESHOLD);
        assertEq(curve.lpTokenReserve(), lpReserve);

        vm.prank(bob);
        (address seededPair, uint256 liquidity) = curve.seedPool();
        assertEq(seededPair, pair);
        assertGt(liquidity, 0);
        assertEq(token.balanceOf(pair), lpReserve);
        assertEq(wbnb.balanceOf(pair), THRESHOLD);
        assertEq(Pass50Pair(pair).balanceOf(lpRecipient), liquidity);
        assertEq(Pass50Pair(pair).totalSupply(), liquidity + 1000);
        assertEq(curve.realBnb(), 0);
        assertTrue(curve.poolSeeded());
        assertTrue(token.pairTradingEnabled());
        // Pass 54: the seeded LP reserve is no longer reported as
        // held by the curve, and the balance invariant still holds.
        assertEq(curve.lpTokenReserve(), 0);
        assertEq(token.balanceOf(address(curve)), curve.lpTokenReserve() + curve.reserveToken());

        vm.expectRevert(abi.encodeWithSelector(BondingCurve.PoolAlreadySeeded.selector, pair));
        curve.seedPool();
    }

    /// Pass 50 finding: the constructor identity-collision checks
    /// cannot see the Launchpad, the LaunchPermit or the verifier
    /// (the Launchpad does not exist yet), so platform / LP recipient
    /// could be wired to one of those system contracts — launches
    /// would succeed while the platform 30% (or the LP) silently
    /// trapped in a contract with no withdrawal path. setLaunchpad is
    /// the first point where all three addresses are known, so the
    /// collision must be refused there.
    function test_platformOrLpCollidingWithLaunchSystemRejected() public {
        for (uint256 kind = 0; kind < 6; kind++) {
            uint256 nonce0 = vm.getNonce(address(this));
            Pass50MockVerifier verifier_ = new Pass50MockVerifier();
            LaunchPermit permit_ = new LaunchPermit(verifier_, keccak256(pk));
            Pass50PancakeFactory pancake_ = new Pass50PancakeFactory();
            Pass50WBNB wbnb_ = new Pass50WBNB();
            RevenueTakeover takeover_ = new RevenueTakeover();
            TaxDistributorDeployer deployer_ = new TaxDistributorDeployer();
            LaunchDeployer launchDeployer_ = new LaunchDeployer();
            // Deployments by this contract in order: verifier, permit,
            // pancake, wbnb, takeover, distributorDeployer,
            // launchDeployer, factory, launchpad — so the launchpad
            // lands at nonce0 + 8 (pass 51 added the launch deployer).
            address predictedPad = vm.computeCreateAddress(address(this), nonce0 + 8);
            address collision = kind % 3 == 0
                ? address(verifier_)
                : kind % 3 == 1 ? address(permit_) : predictedPad;
            address platform_ = kind < 3 ? collision : platform;
            address lp_ = kind < 3 ? lpRecipient : collision;
            TokenFactory factory_ = new TokenFactory(
                platform_,
                CREATOR_SHARE_BPS,
                VIRTUAL_BNB,
                THRESHOLD,
                FOR_SALE_BPS,
                address(pancake_),
                address(wbnb_),
                lp_,
                address(takeover_),
                address(deployer_),
                address(launchDeployer_)
            );
            Launchpad pad_ = new Launchpad(permit_, factory_);
            assertEq(address(pad_), predictedPad);
            vm.expectRevert(TokenFactory.InvalidParams.selector);
            factory_.setLaunchpad(address(pad_));
            assertEq(factory_.launchpad(), address(0));
        }
    }
}

contract Pass50Sstore2Harness {
    function write(bytes calldata data) external returns (address) {
        return Sstore2.write(data);
    }

    function read(address pointer) external view returns (bytes memory) {
        return Sstore2.read(pointer);
    }
}

contract Sstore2FuzzTest is Test {
    Pass50Sstore2Harness internal harness;

    function setUp() public {
        harness = new Pass50Sstore2Harness();
    }

    function _filled(uint256 seed, uint256 len) internal pure returns (bytes memory data) {
        data = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            data[i] = bytes1(uint8(seed >> (8 * (i % 32))) ^ uint8(i));
        }
    }

    /// Round-trip over arbitrary content and length: the pointer's
    /// code is exactly STOP ++ data, reads are byte-equal, and a
    /// second write of the same data lands at a fresh pointer.
    function testFuzz_roundTrip(uint256 seed, uint256 len) public {
        len = bound(len, 0, 4096);
        bytes memory data = _filled(seed, len);
        address pointer = harness.write(data);
        assertEq(pointer.code.length, len + 1);
        assertEq(uint8(pointer.code[0]), 0); // STOP prefix
        bytes memory back = harness.read(pointer);
        assertEq(back.length, len);
        assertEq(keccak256(back), keccak256(data));

        address pointer2 = harness.write(data);
        assertTrue(pointer2 != pointer);
        assertEq(keccak256(harness.read(pointer2)), keccak256(data));
    }

    /// EIP-170 boundary: 24,575 data bytes fit exactly (24,576 with
    /// the STOP byte), 24,576 are refused; empty data round-trips;
    /// calling a data contract is a harmless STOP.
    function test_chunkBoundaries() public {
        bytes memory maxData = _filled(0xC0FFEE, 24_575);
        address pointer = harness.write(maxData);
        assertEq(pointer.code.length, 24_576);
        assertEq(keccak256(harness.read(pointer)), keccak256(maxData));

        vm.expectRevert(abi.encodeWithSelector(Sstore2.ChunkTooLarge.selector, uint256(24_576)));
        harness.write(_filled(1, 24_576));

        address empty = harness.write(new bytes(0));
        assertEq(empty.code.length, 1);
        assertEq(harness.read(empty).length, 0);

        (bool ok,) = pointer.call("");
        assertTrue(ok);
    }

    /// Read does not authenticate the pointer: any codeless address
    /// reverts BadPointer, and any contract's code reads back minus
    /// its first byte. Callers must pin the expected hash (as the
    /// stored-key test does) before trusting the bytes.
    function testFuzz_readPointerClasses(address account) public {
        if (account.code.length == 0) {
            vm.expectRevert(abi.encodeWithSelector(Sstore2.BadPointer.selector, account));
            harness.read(account);
        }
        Pass50Bare bare = new Pass50Bare();
        bytes memory code = address(bare).code;
        bytes memory read = harness.read(address(bare));
        assertEq(read.length, code.length - 1);
        bytes memory expected = new bytes(code.length - 1);
        for (uint256 i = 0; i < expected.length; i++) {
            expected[i] = code[i + 1];
        }
        assertEq(keccak256(read), keccak256(expected));
    }
}

/// @dev Configurable mock BEP-736 precompile, etched onto 0x71: returns
/// `word` in a `retLen`-byte returndata, optionally reverting, and
/// optionally answering 0 unless the input hashes to `expected`.
contract Pass50PrecompileMock {
    uint256 internal immutable _word;
    uint256 internal immutable _retLen;
    bool internal immutable _shouldRevert;
    bytes32 internal immutable _expected;

    constructor(uint256 word_, uint256 retLen_, bool shouldRevert_, bytes32 expected_) {
        _word = word_;
        _retLen = retLen_;
        _shouldRevert = shouldRevert_;
        _expected = expected_;
    }

    fallback() external {
        if (_shouldRevert) revert("precompile boom");
        uint256 word = _word;
        if (_expected != bytes32(0) && keccak256(msg.data) != _expected) word = 0;
        uint256 retLen = _retLen;
        assembly ("memory-safe") {
            mstore(0, word)
            mstore(32, 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)
            return(0, retLen)
        }
    }
}

contract PrecompileVerifierFuzzTest is Test {
    address internal constant PRECOMPILE = address(0x71);

    PrecompileVerifier internal adapter;

    function setUp() public {
        adapter = new PrecompileVerifier();
    }

    function _etch(uint256 word, uint256 retLen, bool shouldRevert, bytes32 expected) internal {
        Pass50PrecompileMock mock = new Pass50PrecompileMock(word, retLen, shouldRevert, expected);
        vm.etch(PRECOMPILE, address(mock).code);
    }

    /// Exact-length gate: even with an active precompile that would
    /// answer 1, any key/signature length other than 1,952 / 3,309
    /// fails — an expanded key is never truncated into the FIPS slot.
    function testFuzz_lengthGate(uint256 keyLen, uint256 sigLen) public {
        keyLen = bound(keyLen, 0, 40_000);
        sigLen = bound(sigLen, 0, 40_000);
        _etch(1, 32, false, bytes32(0));
        bytes4 result = adapter.verify(new bytes(keyLen), bytes32(uint256(1)), new bytes(sigLen));
        if (keyLen == 1952 && sigLen == 3309) {
            assertEq(result, ISigVerifier.verify.selector);
        } else {
            assertEq(result, bytes4(0xffffffff));
        }
    }

    /// Returndata discipline: success iff the call succeeds, returns
    /// exactly 32 bytes, and the word is exactly 1. precompileActive
    /// tracks the 32-byte answer to empty input.
    function testFuzz_returndataDiscipline(uint256 word, uint256 retLen, bool shouldRevert)
        public
    {
        retLen = bound(retLen, 0, 64);
        _etch(word, retLen, shouldRevert, bytes32(0));
        bytes4 result = adapter.verify(new bytes(1952), bytes32(uint256(1)), new bytes(3309));
        bool expectSuccess = !shouldRevert && retLen == 32 && word == 1;
        assertEq(result, expectSuccess ? ISigVerifier.verify.selector : bytes4(0xffffffff));
        assertEq(adapter.precompileActive(), !shouldRevert && retLen == 32);
    }

    /// Input packing is exactly pk || digest || signature: mutating
    /// any single byte of the three fields fails verification against
    /// a precompile that only accepts the original packing.
    function testFuzz_inputPackingMutation(uint256 seed, uint256 position) public {
        bytes memory key = new bytes(1952);
        bytes memory sig = new bytes(3309);
        for (uint256 i = 0; i < key.length; i++) {
            key[i] = bytes1(uint8(seed >> (8 * (i % 32))) ^ uint8(i));
        }
        for (uint256 i = 0; i < sig.length; i++) {
            sig[i] = bytes1(uint8((seed >> 8) >> (8 * (i % 32))) ^ uint8(i * 7));
        }
        bytes32 digest = keccak256(abi.encodePacked(seed, "digest"));
        bytes32 expected = keccak256(abi.encodePacked(key, digest, sig));
        _etch(1, 32, false, expected);
        assertEq(adapter.verify(key, digest, sig), ISigVerifier.verify.selector);

        position = bound(position, 0, 1952 + 32 + 3309 - 1);
        if (position < 1952) {
            key[position] = bytes1(uint8(key[position]) ^ 1);
        } else if (position < 1952 + 32) {
            digest = bytes32(uint256(digest) ^ (uint256(1) << (8 * (position - 1952))));
        } else {
            uint256 i = position - 1952 - 32;
            sig[i] = bytes1(uint8(sig[i]) ^ 1);
        }
        assertEq(adapter.verify(key, digest, sig), bytes4(0xffffffff));
    }
}
