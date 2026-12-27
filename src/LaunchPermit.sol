// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {ISigVerifier} from "./ISigVerifier.sol";

/// @title LaunchPermit
/// @notice One-time launch permit for the pq-bsc meme launchpad. The launch
/// authority signs a permit digest with ML-DSA-65 (FIPS 204, pure mode, empty
/// context); consuming the permit on-chain verifies that signature through
/// an ISigVerifier (pure-contract ZKNOX verifier per CC's route B, or the
/// BEP-736 precompile adapter) and burns the (launcher, nonce) pair.
///
/// The digest binds DOMAIN + chainId + this contract's address + launcher +
/// launch-params hash + nonce + expiry, so a permit cannot be replayed
/// across chains, deployments, launchers, or parameter sets. Only the
/// launcher may consume their own permit (a front-runner cannot burn it).
///
/// Only keccak256(authority public key) is pinned on-chain; the key itself
/// (38,112-byte expanded blob for the pure-contract verifier, 1,952-byte
/// FIPS key for the precompile adapter) is supplied in calldata and checked
/// against the pin before verification.
///
/// This contract only consumes permits; it does not mint anything.
/// @dev Reconstructed 2026-12-27 after the original file was found missing
/// (see PROGRESS.md). ABI and digest encoding match the surviving build
/// artifacts and tools/gen_e2e_vector.mjs, so the existing ML-DSA-65 test
/// vector still verifies end-to-end.
contract LaunchPermit {
    struct LaunchParams {
        string name;
        string symbol;
        uint256 totalSupply;
        address creator;
        bytes32 metadataHash;
    }

    struct Permit {
        address launcher;
        bytes32 launchParamsHash;
        uint256 nonce;
        uint256 expiry;
    }

    bytes32 public constant DOMAIN = keccak256("PQ-BSC LaunchPermit v1");

    ISigVerifier public immutable verifier;
    bytes32 public immutable authorityPkHash;

    mapping(address launcher => mapping(uint256 nonce => bool used)) private _usedNonces;

    event PermitConsumed(
        address indexed launcher, bytes32 indexed launchParamsHash, uint256 nonce, uint256 expiry
    );

    error ZeroAddress();
    error NotLauncher(address caller, address launcher);
    error PermitExpired(uint256 expiry, uint256 nowTs);
    error NonceAlreadyUsed(address launcher, uint256 nonce);
    error WrongAuthorityKey(bytes32 suppliedPkHash);
    error InvalidSignature();

    constructor(ISigVerifier verifier_, bytes32 authorityPkHash_) {
        if (address(verifier_) == address(0)) revert ZeroAddress();
        verifier = verifier_;
        authorityPkHash = authorityPkHash_;
    }

    /// @notice Hash of the launch parameters a permit authorizes. String
    /// fields are hashed first so field boundaries cannot be shifted.
    function hashLaunchParams(LaunchParams calldata p) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256(bytes(p.name)),
                keccak256(bytes(p.symbol)),
                p.totalSupply,
                p.creator,
                p.metadataHash
            )
        );
    }

    /// @notice The exact 32-byte message the authority signs for `permit`
    /// on this chain and this deployment.
    function permitDigest(Permit calldata permit) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                DOMAIN,
                block.chainid,
                address(this),
                permit.launcher,
                permit.launchParamsHash,
                permit.nonce,
                permit.expiry
            )
        );
    }

    function nonceUsed(address launcher, uint256 nonce) public view returns (bool used) {
        return _usedNonces[launcher][nonce];
    }

    /// @notice Verify and burn a permit. Reverts (without burning the nonce)
    /// on any check failure.
    function consumePermit(bytes calldata authorityPk, Permit calldata permit, bytes calldata signature)
        external
    {
        if (msg.sender != permit.launcher) revert NotLauncher(msg.sender, permit.launcher);
        if (block.timestamp > permit.expiry) revert PermitExpired(permit.expiry, block.timestamp);
        if (_usedNonces[permit.launcher][permit.nonce]) {
            revert NonceAlreadyUsed(permit.launcher, permit.nonce);
        }
        bytes32 suppliedPkHash = keccak256(authorityPk);
        if (suppliedPkHash != authorityPkHash) revert WrongAuthorityKey(suppliedPkHash);

        bytes4 result = verifier.verify(authorityPk, permitDigest(permit), signature);
        if (result != ISigVerifier.verify.selector) revert InvalidSignature();

        _usedNonces[permit.launcher][permit.nonce] = true;
        emit PermitConsumed(permit.launcher, permit.launchParamsHash, permit.nonce, permit.expiry);
    }
}
