// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {ZKNOX_dilithium65} from "../vendor-verity/src/ZKNOX_dilithium65.sol";
import {ISigVerifier} from "../src/ISigVerifier.sol";
import {Sstore2} from "../src/Sstore2.sol";

/// @dev Registers a large key in SSTORE2 chunks (BSC EIP-170 caps code at
/// 24,576 bytes, so the 38,112-byte expanded ML-DSA-65 key needs 2 chunks).
contract PkRegistrar {
    uint256 internal constant CHUNK = 24000;

    function register(bytes calldata data) external returns (address[] memory pointers) {
        uint256 n = (data.length + CHUNK - 1) / CHUNK;
        pointers = new address[](n);
        for (uint256 i = 0; i < n; i++) {
            uint256 start = i * CHUNK;
            uint256 end = start + CHUNK > data.length ? data.length : start + CHUNK;
            pointers[i] = Sstore2.write(data[start:end]);
        }
    }

    function readAll(address[] calldata pointers) external view returns (bytes memory data) {
        for (uint256 i = 0; i < pointers.length; i++) {
            data = bytes.concat(data, Sstore2.read(pointers[i]));
        }
    }

    function writeOne(bytes calldata data) external returns (address) {
        return Sstore2.write(data);
    }

    function readOne(address pointer) external view returns (bytes memory) {
        return Sstore2.read(pointer);
    }
}

/// @dev Reconstructed 2026-12-27 (see PROGRESS.md). Gas figures from the
/// original evaluation are recorded there; these tests assert correctness.
contract Sstore2PkTest is Test {
    PkRegistrar internal registrar;
    bytes internal blob;
    bytes internal signature;
    bytes32 internal digest;
    bytes32 internal authorityPkHash;

    function setUp() public {
        registrar = new PkRegistrar();
        string memory json = vm.readFile("test/fixtures/e2e_permit.json");
        blob = vm.parseJsonBytes(json, ".blob");
        signature = vm.parseJsonBytes(json, ".signature");
        digest = vm.parseJsonBytes32(json, ".digest");
        authorityPkHash = vm.parseJsonBytes32(json, ".authorityPkHash");
    }

    function test_chunkedRoundtripByteEqual() public {
        address[] memory pointers = registrar.register(blob);
        assertEq(pointers.length, 2);
        bytes memory back = registrar.readAll(pointers);
        assertEq(back.length, blob.length);
        assertEq(keccak256(back), keccak256(blob));
    }

    function test_storedKeyHashMatchesPinned() public {
        address[] memory pointers = registrar.register(blob);
        assertEq(keccak256(registrar.readAll(pointers)), authorityPkHash);
    }

    function test_singleChunkTooLargeRejected() public {
        vm.expectRevert(abi.encodeWithSelector(Sstore2.ChunkTooLarge.selector, blob.length));
        registrar.writeOne(blob);
    }

    function test_readBadPointerRejected() public {
        vm.expectRevert(abi.encodeWithSelector(Sstore2.BadPointer.selector, address(0xdead)));
        registrar.readOne(address(0xdead));
    }

    function test_realVerifierAcceptsStoredKey() public {
        address[] memory pointers = registrar.register(blob);
        bytes memory stored = registrar.readAll(pointers);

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
        assertEq(verifier.verify(stored, digest, signature), ISigVerifier.verify.selector);
    }
}
