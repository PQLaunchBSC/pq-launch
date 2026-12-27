// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {ISigVerifier} from "../src/ISigVerifier.sol";
import {LaunchPermit} from "../src/LaunchPermit.sol";
import {PrecompileVerifier} from "../src/PrecompileVerifier.sol";

/// @dev Mock BEP-736 precompile: empty input returns a 32-byte zero word
/// (Hooke active), the one expected input returns 1, anything else 0.
/// Etched onto 0x71; the immutable expected hash rides along in the code.
contract MockMldsa65Precompile {
    bytes32 internal immutable expectedInputHash;

    constructor(bytes32 expectedInputHash_) {
        expectedInputHash = expectedInputHash_;
    }

    fallback() external {
        uint256 word = msg.data.length != 0 && keccak256(msg.data) == expectedInputHash ? 1 : 0;
        assembly ("memory-safe") {
            mstore(0, word)
            return(0, 32)
        }
    }
}

/// @dev Reconstructed 2026-12-27 (see PROGRESS.md). Live Chapel behaviour
/// was verified read-only via tools/check_precompile_chapel.mjs.
contract PrecompileVerifierTest is Test {
    address internal constant PRECOMPILE = address(0x71);
    address internal constant LAUNCHER = 0x00000000000000000000000000000000000A11cE;

    PrecompileVerifier internal adapter;
    bytes internal fipsPk;
    bytes internal signature;
    bytes32 internal digest;
    bytes32 internal fipsPkHash;

    function setUp() public {
        adapter = new PrecompileVerifier();
        string memory json = vm.readFile("test/fixtures/e2e_permit.json");
        fipsPk = vm.parseJsonBytes(json, ".fipsPublicKey");
        signature = vm.parseJsonBytes(json, ".signature");
        digest = vm.parseJsonBytes32(json, ".digest");
        fipsPkHash = vm.parseJsonBytes32(json, ".authorityFipsPkHash");
        assertEq(fipsPk.length, 1952);
    }

    function _activateMock(bytes32 expectedDigest) internal {
        bytes32 expected = keccak256(abi.encodePacked(fipsPk, expectedDigest, signature));
        MockMldsa65Precompile mock = new MockMldsa65Precompile(expected);
        vm.etch(PRECOMPILE, address(mock).code);
    }

    function test_failClosedWhenPrecompileInactive() public view {
        // No code at 0x71 (pre-Hooke): must never report success.
        assertFalse(adapter.precompileActive());
        assertEq(adapter.verify(fipsPk, digest, signature), bytes4(0xffffffff));
    }

    function test_verifiesWhenActive() public {
        _activateMock(digest);
        assertTrue(adapter.precompileActive());
        assertEq(adapter.verify(fipsPk, digest, signature), ISigVerifier.verify.selector);
    }

    function test_tamperedDigestRejected() public {
        _activateMock(digest);
        assertEq(
            adapter.verify(fipsPk, bytes32(uint256(digest) ^ 1), signature), bytes4(0xffffffff)
        );
    }

    function test_wrongKeyLengthRejected() public {
        _activateMock(digest);
        // The 38,112-byte expanded key must not be truncated into the slot.
        assertEq(adapter.verify(new bytes(38112), digest, signature), bytes4(0xffffffff));
        assertEq(adapter.verify(fipsPk, digest, new bytes(100)), bytes4(0xffffffff));
    }

    function test_launchPermitViaPrecompileConsumeAndReplay() public {
        LaunchPermit permit = new LaunchPermit(adapter, fipsPkHash);
        LaunchPermit.Permit memory p = LaunchPermit.Permit({
            launcher: LAUNCHER,
            launchParamsHash: keccak256("params"),
            nonce: 1,
            expiry: 1_900_000_000
        });
        _activateMock(permit.permitDigest(p));
        vm.warp(1_800_000_000);
        vm.startPrank(LAUNCHER);
        permit.consumePermit(fipsPk, p, signature);
        assertTrue(permit.nonceUsed(LAUNCHER, 1));
        vm.expectRevert(
            abi.encodeWithSelector(LaunchPermit.NonceAlreadyUsed.selector, LAUNCHER, uint256(1))
        );
        permit.consumePermit(fipsPk, p, signature);
        vm.stopPrank();
    }
}
