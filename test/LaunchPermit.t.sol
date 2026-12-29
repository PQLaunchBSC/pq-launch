// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {ISigVerifier} from "../src/ISigVerifier.sol";
import {LaunchPermit} from "../src/LaunchPermit.sol";

/// @dev Mock verifier: a "signature" is valid iff it equals the digest
/// itself, so tampering with any digest-bound field invalidates it. The
/// real ML-DSA-65 verifier is covered by LaunchPermitE2E.t.sol.
/// Reconstructed 2026-12-27 (see PROGRESS.md).
contract MockVerifier is ISigVerifier {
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

contract LaunchPermitTest is Test {
    LaunchPermit internal permit;
    bytes internal pk = hex"aabbcc";
    address internal launcher = address(0xa11ce);
    uint256 internal expiry = 1_900_000_000;

    function setUp() public {
        permit = new LaunchPermit(new MockVerifier(), keccak256(pk));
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

    function _permit() internal view returns (LaunchPermit.Permit memory) {
        return LaunchPermit.Permit({
            launcher: launcher,
            launchParamsHash: permit.hashLaunchParams(_params()),
            nonce: 1,
            expiry: expiry
        });
    }

    function _sig(LaunchPermit.Permit memory p) internal view returns (bytes memory) {
        return abi.encodePacked(permit.permitDigest(p));
    }

    function test_consumePermit() public {
        LaunchPermit.Permit memory p = _permit();
        bytes memory sig = _sig(p);
        vm.prank(launcher);
        permit.consumePermit(pk, p, sig);
        assertTrue(permit.nonceUsed(launcher, 1));
    }

    function test_replayRejected() public {
        LaunchPermit.Permit memory p = _permit();
        bytes memory sig = _sig(p);
        vm.startPrank(launcher);
        permit.consumePermit(pk, p, sig);
        vm.expectRevert(
            abi.encodeWithSelector(LaunchPermit.NonceAlreadyUsed.selector, launcher, uint256(1))
        );
        permit.consumePermit(pk, p, sig);
        vm.stopPrank();
    }

    function test_expiredRejected() public {
        LaunchPermit.Permit memory p = _permit();
        bytes memory sig = _sig(p);
        vm.warp(expiry + 1);
        vm.prank(launcher);
        vm.expectRevert(
            abi.encodeWithSelector(LaunchPermit.PermitExpired.selector, expiry, expiry + 1)
        );
        permit.consumePermit(pk, p, sig);
        assertFalse(permit.nonceUsed(launcher, 1));
    }

    function test_notLauncherRejectedAndNonceNotBurned() public {
        LaunchPermit.Permit memory p = _permit();
        bytes memory sig = _sig(p);
        vm.prank(address(0xbad));
        vm.expectRevert(
            abi.encodeWithSelector(LaunchPermit.NotLauncher.selector, address(0xbad), launcher)
        );
        permit.consumePermit(pk, p, sig);
        assertFalse(permit.nonceUsed(launcher, 1));
    }

    function test_wrongAuthorityKeyRejected() public {
        LaunchPermit.Permit memory p = _permit();
        bytes memory wrongPk = hex"ddeeff";
        bytes memory sig = _sig(p);
        vm.prank(launcher);
        vm.expectRevert(
            abi.encodeWithSelector(LaunchPermit.WrongAuthorityKey.selector, keccak256(wrongPk))
        );
        permit.consumePermit(wrongPk, p, sig);
        assertFalse(permit.nonceUsed(launcher, 1));
    }

    function test_tamperedParamsRejectedAndNonceNotBurned() public {
        LaunchPermit.Permit memory p = _permit();
        bytes memory sig = _sig(p);
        p.launchParamsHash = keccak256("other params");
        vm.prank(launcher);
        vm.expectRevert(LaunchPermit.InvalidSignature.selector);
        permit.consumePermit(pk, p, sig);
        assertFalse(permit.nonceUsed(launcher, 1));
    }

    function test_digestBindsChainId() public {
        LaunchPermit.Permit memory p = _permit();
        vm.chainId(97);
        bytes32 digest97 = permit.permitDigest(p);
        vm.chainId(56);
        assertTrue(digest97 != permit.permitDigest(p));
    }

    function test_digestBindsContractAddress() public {
        LaunchPermit other = new LaunchPermit(new MockVerifier(), keccak256(pk));
        LaunchPermit.Permit memory p = _permit();
        assertTrue(permit.permitDigest(p) != other.permitDigest(p));
    }

    function test_hashLaunchParamsDistinguishesFields() public view {
        LaunchPermit.LaunchParams memory a = _params();
        LaunchPermit.LaunchParams memory b = _params();
        b.symbol = "QCAU";
        assertTrue(permit.hashLaunchParams(a) != permit.hashLaunchParams(b));
        // Field-boundary shift must not collide: ("AB","C") vs ("A","BC").
        a.name = "AB";
        a.symbol = "C";
        b.name = "A";
        b.symbol = "BC";
        assertTrue(permit.hashLaunchParams(a) != permit.hashLaunchParams(b));
    }

    function test_constructorRejectsZeroVerifier() public {
        vm.expectRevert(LaunchPermit.ZeroAddress.selector);
        new LaunchPermit(ISigVerifier(address(0)), keccak256(pk));
    }

    function test_constructorRejectsZeroAuthorityPkHash() public {
        MockVerifier verifier = new MockVerifier();
        vm.expectRevert(LaunchPermit.ZeroAuthorityPkHash.selector);
        new LaunchPermit(verifier, bytes32(0));
    }
}
