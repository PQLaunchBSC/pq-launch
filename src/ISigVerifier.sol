// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @notice ERC-7913-style signature verifier interface, matching the vendored
/// ZKNOX ML-DSA-65 verifier (vendor-verity): `verify` returns its own
/// selector on success and 0xffffffff on failure.
/// @dev Reconstructed 2026-12-27 after the original src/test files were found
/// missing (see PROGRESS.md); ABI matches the surviving build artifacts.
interface ISigVerifier {
    function setKey(bytes calldata key) external returns (bytes memory);

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4);
}
