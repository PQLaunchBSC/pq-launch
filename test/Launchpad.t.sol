// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {ISigVerifier} from "../src/ISigVerifier.sol";
import {LaunchPermit} from "../src/LaunchPermit.sol";
import {Launchpad, ITokenFactory, ILaunchedToken} from "../src/Launchpad.sol";

/// @dev Same mock convention as LaunchPermit.t.sol: signature == digest.
contract MockVerifierLaunchpad is ISigVerifier {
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

contract MockFactory is ITokenFactory {
    bool public shouldRevert;
    bool public returnZero;
    address public fixedReturn;
    address public lastToken;
    uint256 public supplyOverride; // 0 = use params.totalSupply
    string public symbolOverride; // "" = use params.symbol

    function setShouldRevert(bool v) external {
        shouldRevert = v;
    }

    function setReturnZero(bool v) external {
        returnZero = v;
    }

    function setFixedReturn(address v) external {
        fixedReturn = v;
    }

    function setSupplyOverride(uint256 v) external {
        supplyOverride = v;
    }

    function setSymbolOverride(string calldata v) external {
        symbolOverride = v;
    }

    function createToken(LaunchPermit.LaunchParams calldata params) external returns (address) {
        if (shouldRevert) revert("factory boom");
        if (returnZero) return address(0);
        if (fixedReturn != address(0)) return fixedReturn;
        string memory symbol_ = params.symbol;
        if (bytes(symbolOverride).length != 0) symbol_ = symbolOverride;
        lastToken = address(
            new MockToken(
                params.name,
                symbol_,
                supplyOverride == 0 ? params.totalSupply : supplyOverride
            )
        );
        return lastToken;
    }
}

contract MockToken is ILaunchedToken {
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

/// @dev Has code but none of the BEP-20 metadata views.
contract BareContract {}

contract LaunchpadTest is Test {
    LaunchPermit internal permit;
    Launchpad internal pad;
    MockFactory internal factory;
    bytes internal pk = hex"aabbcc";
    address internal launcher = address(0xa11ce);
    uint256 internal expiry = 1_900_000_000;

    function setUp() public {
        permit = new LaunchPermit(new MockVerifierLaunchpad(), keccak256(pk));
        factory = new MockFactory();
        pad = new Launchpad(permit, factory);
        permit.setConsumer(address(pad));
        vm.warp(1_800_000_000);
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

    function _permit(uint256 nonce) internal view returns (LaunchPermit.Permit memory) {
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

    function _selector(bytes memory err) internal pure returns (bytes4 sel) {
        require(err.length >= 4, "short revert data");
        assembly {
            sel := mload(add(err, 32))
        }
    }

    function test_launchAtomicSuccess() public {
        LaunchPermit.Permit memory p = _permit(1);
        bytes memory sig = _sig(p); // precompute: external call would eat the prank
        vm.prank(launcher);
        address token = pad.launch(pk, _params(), p, sig);
        assertTrue(token != address(0));
        assertEq(pad.tokenOf(p.launchParamsHash), token);
        assertTrue(permit.nonceUsed(launcher, 1));
    }

    function test_factoryRevertDoesNotBurnNonceAndRetryWorks() public {
        LaunchPermit.Permit memory p = _permit(1);
        bytes memory sig = _sig(p);
        factory.setShouldRevert(true);
        vm.prank(launcher);
        vm.expectRevert(bytes("factory boom"));
        pad.launch(pk, _params(), p, sig);
        assertFalse(permit.nonceUsed(launcher, 1));
        assertEq(pad.tokenOf(p.launchParamsHash), address(0));

        factory.setShouldRevert(false);
        vm.prank(launcher);
        address token = pad.launch(pk, _params(), p, sig);
        assertTrue(token != address(0));
        assertTrue(permit.nonceUsed(launcher, 1));
    }

    function test_factoryZeroDoesNotBurnNonce() public {
        LaunchPermit.Permit memory p = _permit(1);
        factory.setReturnZero(true);
        bytes memory sig = _sig(p);
        vm.prank(launcher);
        vm.expectRevert(Launchpad.FactoryReturnedZero.selector);
        pad.launch(pk, _params(), p, sig);
        assertFalse(permit.nonceUsed(launcher, 1));
    }

    function test_paramsMismatchRejectedNonceNotBurned() public {
        LaunchPermit.Permit memory p = _permit(1);
        LaunchPermit.LaunchParams memory other = _params();
        other.totalSupply = 2_000_000_000 ether; // inflate supply after signing
        bytes memory sig = _sig(p);
        bytes memory expected = abi.encodeWithSelector(
            Launchpad.ParamsHashMismatch.selector,
            permit.hashLaunchParams(other),
            p.launchParamsHash
        );
        vm.prank(launcher);
        vm.expectRevert(expected);
        pad.launch(pk, other, p, sig);
        assertFalse(permit.nonceUsed(launcher, 1));
    }

    function test_notCreatorRejected() public {
        LaunchPermit.Permit memory p = _permit(1);
        bytes memory sig = _sig(p);
        vm.prank(address(0xbad));
        vm.expectRevert(
            abi.encodeWithSelector(Launchpad.NotCreator.selector, address(0xbad), launcher)
        );
        pad.launch(pk, _params(), p, sig);
        assertFalse(permit.nonceUsed(launcher, 1));
    }

    function test_duplicateParamsRejectedEvenWithFreshNonce() public {
        LaunchPermit.Permit memory p1 = _permit(1);
        bytes memory sig1 = _sig(p1);
        vm.prank(launcher);
        pad.launch(pk, _params(), p1, sig1);

        LaunchPermit.Permit memory p2 = _permit(2); // same params, new permit
        bytes memory sig2 = _sig(p2);
        bytes memory expected = abi.encodeWithSelector(
            Launchpad.AlreadyLaunched.selector,
            p2.launchParamsHash,
            pad.tokenOf(p2.launchParamsHash)
        );
        vm.prank(launcher);
        vm.expectRevert(expected);
        pad.launch(pk, _params(), p2, sig2);
        assertFalse(permit.nonceUsed(launcher, 2));
    }

    function test_consumerSetOnceOnlyDeployer() public {
        LaunchPermit fresh = new LaunchPermit(new MockVerifierLaunchpad(), keccak256(pk));
        vm.prank(address(0xbad));
        vm.expectRevert(abi.encodeWithSelector(LaunchPermit.NotDeployer.selector, address(0xbad)));
        fresh.setConsumer(address(pad));

        // Pass 38: a Launchpad bound to a DIFFERENT permit (stale
        // deployment) is refused and the slot stays open.
        vm.expectRevert(abi.encodeWithSelector(LaunchPermit.WiringMismatch.selector, address(pad)));
        fresh.setConsumer(address(pad));
        assertEq(fresh.consumer(), address(0));
        Launchpad freshPad = new Launchpad(fresh, factory);
        fresh.setConsumer(address(freshPad));
        assertEq(fresh.consumer(), address(freshPad));
        vm.expectRevert(
            abi.encodeWithSelector(LaunchPermit.ConsumerAlreadySet.selector, address(freshPad))
        );
        fresh.setConsumer(address(0x1234));
    }

    function test_strangerCannotConsumeDirectlyButLauncherStillCan() public {
        LaunchPermit.Permit memory p = _permit(7);
        bytes memory sig = _sig(p);
        vm.prank(address(0xbad));
        vm.expectRevert(
            abi.encodeWithSelector(LaunchPermit.NotLauncher.selector, address(0xbad), launcher)
        );
        permit.consumePermit(pk, p, sig);
        assertFalse(permit.nonceUsed(launcher, 7));

        vm.prank(launcher);
        permit.consumePermit(pk, p, sig);
        assertTrue(permit.nonceUsed(launcher, 7));
    }

    function test_factoryReturningEoaDoesNotBurnNonce() public {
        LaunchPermit.Permit memory p = _permit(1);
        factory.setFixedReturn(address(0xbeef)); // EOA, also covers sentinel-style returns
        bytes memory sig = _sig(p);
        vm.prank(launcher);
        vm.expectRevert(
            abi.encodeWithSelector(Launchpad.FactoryReturnedNonContract.selector, address(0xbeef))
        );
        pad.launch(pk, _params(), p, sig);
        assertFalse(permit.nonceUsed(launcher, 1));
        assertEq(pad.tokenOf(p.launchParamsHash), address(0));
    }

    function test_factoryReturningSameTokenTwiceRejected() public {
        LaunchPermit.Permit memory p1 = _permit(1);
        bytes memory sig1 = _sig(p1);
        vm.prank(launcher);
        address token = pad.launch(pk, _params(), p1, sig1);
        assertTrue(pad.isLaunchedToken(token));

        // Different params (new permit) but factory hands back the same token.
        LaunchPermit.LaunchParams memory other = _params();
        other.symbol = "QCAT2";
        LaunchPermit.Permit memory p2 = LaunchPermit.Permit({
            launcher: launcher,
            launchParamsHash: permit.hashLaunchParams(other),
            nonce: 2,
            expiry: expiry
        });
        factory.setFixedReturn(token);
        bytes memory sig2 = _sig(p2);
        vm.prank(launcher);
        vm.expectRevert(
            abi.encodeWithSelector(Launchpad.FactoryReturnedDuplicateToken.selector, token)
        );
        pad.launch(pk, other, p2, sig2);
        assertFalse(permit.nonceUsed(launcher, 2));
    }

    function test_zeroSupplyParamsRejectedNonceNotBurned() public {
        LaunchPermit.LaunchParams memory bad = _params();
        bad.totalSupply = 0;
        LaunchPermit.Permit memory p = LaunchPermit.Permit({
            launcher: launcher,
            launchParamsHash: permit.hashLaunchParams(bad),
            nonce: 1,
            expiry: expiry
        });
        bytes memory sig = _sig(p);
        vm.prank(launcher);
        vm.expectRevert(Launchpad.InvalidParams.selector);
        pad.launch(pk, bad, p, sig);
        assertFalse(permit.nonceUsed(launcher, 1));
    }

    function test_consumerMustBeContract() public {
        LaunchPermit fresh = new LaunchPermit(new MockVerifierLaunchpad(), keccak256(pk));
        vm.expectRevert(
            abi.encodeWithSelector(LaunchPermit.NotContract.selector, address(0xbeef))
        );
        fresh.setConsumer(address(0xbeef)); // EOA consumer could burn permits without minting
        assertEq(fresh.consumer(), address(0));
    }

    function test_wiringMustBeContracts() public {
        vm.expectRevert(
            abi.encodeWithSelector(LaunchPermit.NotContract.selector, address(0xbeef))
        );
        new LaunchPermit(ISigVerifier(address(0xbeef)), keccak256(pk));

        vm.expectRevert(abi.encodeWithSelector(Launchpad.NotContract.selector, address(0xbeef)));
        new Launchpad(permit, ITokenFactory(address(0xbeef)));
    }

    function test_factoryWrongSupplyRejectedNonceNotBurnedAndRetryWorks() public {
        LaunchPermit.Permit memory p = _permit(1);
        bytes memory sig = _sig(p);
        factory.setSupplyOverride(1); // factory mints far less than permitted
        // The wrong-supply token address is only known after creation, so
        // match on the error selector via a low-level call instead.
        vm.prank(launcher);
        (bool ok, bytes memory err) =
            address(pad).call(abi.encodeCall(Launchpad.launch, (pk, _params(), p, sig)));
        assertFalse(ok);
        assertTrue(_selector(err) == Launchpad.TokenSupplyMismatch.selector);
        assertFalse(permit.nonceUsed(launcher, 1));
        assertEq(pad.tokenOf(p.launchParamsHash), address(0));

        factory.setSupplyOverride(0);
        vm.prank(launcher);
        address token = pad.launch(pk, _params(), p, sig);
        assertEq(ILaunchedToken(token).totalSupply(), _params().totalSupply);
        assertTrue(permit.nonceUsed(launcher, 1));
    }

    function test_factoryWrongSymbolRejectedNonceNotBurned() public {
        LaunchPermit.Permit memory p = _permit(1);
        bytes memory sig = _sig(p);
        factory.setSymbolOverride("EVIL");
        vm.prank(launcher);
        (bool ok, bytes memory err) =
            address(pad).call(abi.encodeCall(Launchpad.launch, (pk, _params(), p, sig)));
        assertFalse(ok);
        assertTrue(_selector(err) == Launchpad.TokenMetadataMismatch.selector);
        assertFalse(permit.nonceUsed(launcher, 1));
    }

    function test_factoryReturningTokenWithoutMetadataRejected() public {
        LaunchPermit.Permit memory p = _permit(1);
        bytes memory sig = _sig(p);
        BareContract bare = new BareContract();
        factory.setFixedReturn(address(bare));
        vm.prank(launcher);
        vm.expectRevert(
            abi.encodeWithSelector(Launchpad.FactoryReturnedInvalidToken.selector, address(bare))
        );
        pad.launch(pk, _params(), p, sig);
        assertFalse(permit.nonceUsed(launcher, 1));
    }

    function test_factoryReturningSystemContractRejected() public {
        LaunchPermit.Permit memory p = _permit(1);
        bytes memory sig = _sig(p);
        address[3] memory systemContracts = [address(pad), address(permit), address(factory)];
        for (uint256 i = 0; i < systemContracts.length; i++) {
            factory.setFixedReturn(systemContracts[i]);
            vm.prank(launcher);
            vm.expectRevert(
                abi.encodeWithSelector(
                    Launchpad.FactoryReturnedSystemContract.selector, systemContracts[i]
                )
            );
            pad.launch(pk, _params(), p, sig);
            assertFalse(permit.nonceUsed(launcher, 1));
        }
        factory.setFixedReturn(address(0));
        vm.prank(launcher);
        address token = pad.launch(pk, _params(), p, sig);
        assertTrue(token != address(0));
        assertTrue(permit.nonceUsed(launcher, 1));
    }

    function test_launchBeforeConsumerWiredReverts() public {
        LaunchPermit unwired = new LaunchPermit(new MockVerifierLaunchpad(), keccak256(pk));
        Launchpad pad2 = new Launchpad(unwired, factory);
        LaunchPermit.LaunchParams memory params = _params();
        LaunchPermit.Permit memory p = LaunchPermit.Permit({
            launcher: launcher,
            launchParamsHash: unwired.hashLaunchParams(params),
            nonce: 1,
            expiry: expiry
        });
        bytes memory sig = abi.encodePacked(unwired.permitDigest(p));
        vm.prank(launcher);
        vm.expectRevert(
            abi.encodeWithSelector(LaunchPermit.NotLauncher.selector, address(pad2), launcher)
        );
        pad2.launch(pk, params, p, sig);
        assertFalse(unwired.nonceUsed(launcher, 1));
    }

    // Pass 38: dust/oversized params rejected before the permit burns.
    // Pass 54: the dust case is one below MIN_TOTAL_SUPPLY.
    function test_paramBoundsRejectedNonceNotBurned() public {
        LaunchPermit.LaunchParams memory bad = _params();
        bad.totalSupply = pad.MIN_TOTAL_SUPPLY() - 1;
        LaunchPermit.Permit memory p = LaunchPermit.Permit({
            launcher: launcher,
            launchParamsHash: permit.hashLaunchParams(bad),
            nonce: 41,
            expiry: expiry
        });
        bytes memory sig = _sig(p);
        vm.prank(launcher);
        vm.expectRevert(Launchpad.InvalidParams.selector);
        pad.launch(pk, bad, p, sig);
        assertFalse(permit.nonceUsed(launcher, 41));

        bad = _params();
        bad.totalSupply = 1e30 + 1;
        p.launchParamsHash = permit.hashLaunchParams(bad);
        p.nonce = 42;
        sig = _sig(p);
        vm.prank(launcher);
        vm.expectRevert(Launchpad.InvalidParams.selector);
        pad.launch(pk, bad, p, sig);
        assertFalse(permit.nonceUsed(launcher, 42));

        bad = _params();
        bad.symbol = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789ABCDE"; // 65 bytes
        p.launchParamsHash = permit.hashLaunchParams(bad);
        p.nonce = 43;
        sig = _sig(p);
        vm.prank(launcher);
        vm.expectRevert(Launchpad.InvalidParams.selector);
        pad.launch(pk, bad, p, sig);
        assertFalse(permit.nonceUsed(launcher, 43));
    }
}
