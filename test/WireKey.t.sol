// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {ZKNOX_dilithium65} from "../vendor-verity/src/ZKNOX_dilithium65.sol";
import {ZKNOX_mldsa_wire} from "../vendor-verity/src/ZKNOX_mldsa_wire.sol";
import {ISigVerifier} from "../src/ISigVerifier.sol";

interface IWireVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4, bytes32 expandedKeyHash);
    function expandKey(bytes calldata key) external view returns (bytes memory);
}

/// @dev Wire-key transports of the e2e test authority key
/// (test/fixtures/wire_permit.json, tools/gen_wire_fixture.py): t23b0,
/// t10b0, t10b16, t10whole. Evaluation conclusion (PROGRESS.md 2026-12-27
/// 06:30): under BSC pricing only t23b0 helps; the 2 KB t10whole costs
/// ~3.2x the expanded key in execution. Reconstructed 2026-12-27.
contract WireKeyTest is Test {
    IWireVerifier internal wire;
    bytes[] internal wires;
    bytes internal signature;
    bytes32 internal digest;
    bytes32 internal authorityPkHash;

    function setUp() public {
        string memory json = vm.readFile("test/fixtures/wire_permit.json");
        wires = vm.parseJsonBytesArray(json, ".wires");
        signature = vm.parseJsonBytes(json, ".signature");
        digest = vm.parseJsonBytes32(json, ".digest");
        authorityPkHash = vm.parseJsonBytes32(json, ".authorityPkHash");
        assertEq(wires.length, 4);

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
        address helper;
        assembly ("memory-safe") {
            helper := create(0, add(initCode, 32), mload(initCode))
        }
        ZKNOX_dilithium65 verifier = new ZKNOX_dilithium65(helper);
        wire = IWireVerifier(address(new ZKNOX_mldsa_wire(address(0), address(verifier), address(0))));
    }

    function test_allTransportsVerifyAndHashMatches() public view {
        for (uint256 i = 0; i < wires.length; i++) {
            (bytes4 result, bytes32 expandedHash) = wire.verify(wires[i], digest, signature);
            assertEq(result, ISigVerifier.verify.selector);
            assertEq(expandedHash, authorityPkHash);
        }
    }

    function test_tamperedSignatureRejected() public view {
        bytes memory bad = signature;
        bad[100] = bytes1(uint8(bad[100]) ^ 1);
        (bytes4 result,) = wire.verify(wires[0], digest, bad);
        assertEq(result, bytes4(0xffffffff));
    }

    function test_t10wholeExpandsToOriginalBlob() public view {
        string memory json = vm.readFile("test/fixtures/e2e_permit.json");
        bytes memory blob = vm.parseJsonBytes(json, ".blob");
        bytes memory expanded = wire.expandKey(wires[3]);
        assertEq(expanded.length, blob.length);
        assertEq(keccak256(expanded), keccak256(blob));
    }

    function test_t23b0CheaperExecutionThanT10whole() public view {
        uint256 g0 = gasleft();
        wire.verify(wires[0], digest, signature);
        uint256 t23b0Gas = g0 - gasleft();
        g0 = gasleft();
        wire.verify(wires[3], digest, signature);
        uint256 t10wholeGas = g0 - gasleft();
        assertLt(t23b0Gas, t10wholeGas);
    }
}
