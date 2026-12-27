// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {ISigVerifier} from "./ISigVerifier.sol";

/// @title PrecompileVerifier
/// @notice ISigVerifier adapter for the BEP-736 ML-DSA-65 precompile at 0x71
/// (BNB Chain Hooke hard fork; live on Chapel testnet since 2026-12-21,
/// mainnet not yet active as of 2026-12-27 — see PROGRESS.md).
///
/// Precompile input is exactly FIPS public key (1,952 B) || message (32 B)
/// || signature (3,309 B), pure mode with empty context — the same form
/// LaunchPermit digests are signed in. It returns a 32-byte word: 1 = valid,
/// 0 = invalid.
///
/// CC chose route B (pure-contract verification, no precompile dependency);
/// this adapter is kept as an optional cheaper path, not the default.
///
/// Fail-closed: before Hooke, 0x71 is an empty account and calls return
/// empty data, so anything other than returndatasize == 32 with word == 1
/// is reported as failure (0xffffffff), never as success.
/// @dev Reconstructed 2026-12-27 after the original file was found missing
/// (see PROGRESS.md); ABI matches the surviving build artifacts.
contract PrecompileVerifier is ISigVerifier {
    address public constant MLDSA65_PRECOMPILE = address(0x71);
    uint256 public constant PK_BYTES = 1952;
    uint256 public constant SIG_BYTES = 3309;

    /// @notice Identity, like the vendored verifier's setKey: nothing stored.
    function setKey(bytes calldata key) external pure returns (bytes memory) {
        return key;
    }

    /// @notice True once Hooke is active: empty input returns a 32-byte zero
    /// word from the precompile, vs empty returndata from an empty account.
    function precompileActive() external view returns (bool) {
        (bool ok, bytes memory ret) = MLDSA65_PRECOMPILE.staticcall("");
        return ok && ret.length == 32;
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature)
        external
        view
        returns (bytes4)
    {
        // Exact lengths only: a 38,112-byte expanded key must never be
        // truncated into the precompile's FIPS-key slot.
        if (key.length != PK_BYTES || signature.length != SIG_BYTES) return bytes4(0xffffffff);

        bytes memory input = abi.encodePacked(key, hash, signature);
        (bool ok, bytes memory ret) = MLDSA65_PRECOMPILE.staticcall(input);
        if (!ok || ret.length != 32) return bytes4(0xffffffff);
        uint256 word;
        assembly ("memory-safe") {
            word := mload(add(ret, 32))
        }
        return word == 1 ? ISigVerifier.verify.selector : bytes4(0xffffffff);
    }
}
