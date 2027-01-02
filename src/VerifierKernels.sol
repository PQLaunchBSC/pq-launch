// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @title VerifierKernels
/// @notice Addresses of the route-B ML-DSA-65 verifier's two arithmetic
/// kernels (matrix65 / forward65 in the vendored ZKNOX_dilithium65).
/// The kernels are `private immutable` with no getters and no token
/// rescue path, so like the verifier and its F1600 helper they must
/// never receive creator tax, the platform share, or graduation LP —
/// anything sent there is trapped forever. The vendor code is a
/// submodule we do not edit, so the addresses are derived instead:
/// the verifier's constructor creates exactly two contracts, matrix
/// kernel first and forward kernel second, via plain CREATE, so they
/// sit at the verifier's CREATE nonces 1 and 2.
///
/// Fragility, accepted deliberately: if a future vendor update
/// changes the kernel creation order or creates anything else first,
/// this derivation silently points at the wrong addresses. The pin
/// test in test/TokenFactory.t.sol deploys the real verifier and
/// checks the codehash at both derived addresses against the vendor's
/// MATRIX65_HASH / FUSED65_HASH, so such an update fails the suite
/// instead of shipping a stale blacklist. Callers must only apply
/// this to a verifier that actually exposes f1600Helper() (route B);
/// the precompile adapter creates no kernels, and blacklisting its
/// nonce-1/2 CREATE addresses would block unrelated accounts.
library VerifierKernels {
    /// @notice CREATE address of `creator`'s `nonce`-th contract.
    /// Only single-byte nonces (1..127) are supported — the kernels
    /// are nonces 1 and 2, and the RLP encoding below assumes it:
    /// list(0xd6) || string(0x94) || creator || nonce.
    function kernelAddress(address creator, uint8 nonce) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xd6), bytes1(0x94), creator, nonce)))));
    }

    /// @notice Whether `account` is one of `verifier`'s two kernels.
    function isKernel(address verifier, address account) internal pure returns (bool) {
        return account == kernelAddress(verifier, 1) || account == kernelAddress(verifier, 2);
    }
}
