// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Script, console2} from "forge-std/Script.sol";
import {ZKNOX_dilithium65} from "../vendor-verity/src/ZKNOX_dilithium65.sol";
import {ISigVerifier} from "../src/ISigVerifier.sol";
import {LaunchPermit} from "../src/LaunchPermit.sol";

/// @notice Route B (CC's decision): pure-contract ML-DSA-65 verification.
/// Deploys, in order:
///   1. the Keccak-f[1600] helper (vendored init code; the verifier pins its
///      runtime codehash, so any other bytecode makes step 2 revert),
///   2. ZKNOX_dilithium65 (stateless verifier; creates its own kernels),
///   3. LaunchPermit pinned to keccak256(expanded authority public key).
///
/// Required env:
///   AUTHORITY_PK_HASH  0x… keccak256 of the 38,112-byte expanded ML-DSA-65
///                      authority public key (never the test fixture hash on
///                      a real deployment).
/// Safety: refuses BSC mainnet (chainId 56) unless ALLOW_MAINNET=1 is set
/// explicitly — mainnet deployment needs CC's approval first.
///
/// Local dry run:
///   anvil &
///   AUTHORITY_PK_HASH=0x… forge script script/Deploy.s.sol \
///     --rpc-url http://127.0.0.1:8545 --broadcast --unlocked \
///     --sender 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
contract Deploy is Script {
    function run() external returns (address helper, address verifier, address permit) {
        bytes32 authorityPkHash = vm.envBytes32("AUTHORITY_PK_HASH");
        require(authorityPkHash != bytes32(0), "AUTHORITY_PK_HASH is zero");
        if (block.chainid == 56) {
            require(vm.envOr("ALLOW_MAINNET", uint256(0)) == 1, "mainnet blocked: set ALLOW_MAINNET=1 only with CC approval");
        }

        vm.startBroadcast();

        helper = _deployF1600Helper();
        ZKNOX_dilithium65 v = new ZKNOX_dilithium65(helper);
        LaunchPermit p = new LaunchPermit(ISigVerifier(address(v)), authorityPkHash);

        vm.stopBroadcast();

        verifier = address(v);
        permit = address(p);

        // Post-deploy wiring checks (read-only; run against the broadcast
        // simulation locally and the fork state when broadcasting).
        require(v.f1600Helper() == helper, "verifier helper mismatch");
        require(address(p.verifier()) == verifier, "permit verifier mismatch");
        require(p.authorityPkHash() == authorityPkHash, "permit pk hash mismatch");
        require(helper.code.length <= 24_576, "helper exceeds EIP-170");
        require(verifier.code.length <= 24_576, "verifier exceeds EIP-170");
        require(permit.code.length <= 24_576, "permit exceeds EIP-170");

        console2.log("chainId        ", block.chainid);
        console2.log("f1600Helper    ", helper, helper.code.length, "bytes");
        console2.log("verifier       ", verifier, verifier.code.length, "bytes");
        console2.log("launchPermit   ", permit, permit.code.length, "bytes");
        console2.log("authorityPkHash", vm.toString(authorityPkHash));
    }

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
}
