// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @title Sstore2
/// @notice Store bytes as contract code (SSTORE2 pattern) and read them back
/// with EXTCODECOPY. Used to evaluate registering the 38,112-byte expanded
/// ML-DSA-65 authority key once instead of sending it in calldata on every
/// launch (see PROGRESS.md 2026-12-27 06:00: break-even ~14 launches under
/// BSC's EIP-7623 calldata floor).
///
/// BSC enforces EIP-170 MaxCodeSize = 24,576, so the expanded key does not
/// fit in one data contract and must be chunked by the caller (e.g. 24,000
/// bytes per chunk). The guard here rejects any single chunk that cannot
/// fit, since Foundry locally does not enforce EIP-170 by default.
/// @dev Reconstructed 2026-12-27 after the original file was found missing
/// (see PROGRESS.md); error ABI matches the surviving build artifacts.
library Sstore2 {
    /// @dev Runtime code is 1 STOP byte + data, capped at 24,576 (EIP-170).
    uint256 internal constant MAX_CHUNK = 24575;

    error ChunkTooLarge(uint256 size);
    error CreateFailed();
    error BadPointer(address pointer);

    /// @notice Deploy `data` as a data contract; returns its address.
    function write(bytes memory data) internal returns (address pointer) {
        if (data.length > MAX_CHUNK) revert ChunkTooLarge(data.length);
        // Init code: CODECOPY the runtime (STOP ++ data) appended after the
        // 11-byte init prefix, then RETURN it.
        // Init prefix (12 bytes): PUSH2 size, DUP1, PUSH1 12, PUSH1 0,
        // CODECOPY, PUSH1 0, RETURN. Runtime follows at offset 12:
        // STOP ++ data.
        bytes memory initCode = abi.encodePacked(
            hex"61",
            uint16(data.length + 1),
            hex"80600c6000396000f3",
            hex"00",
            data
        );
        assembly ("memory-safe") {
            pointer := create(0, add(initCode, 32), mload(initCode))
        }
        if (pointer == address(0)) revert CreateFailed();
    }

    /// @notice Read back the full payload stored at `pointer`.
    function read(address pointer) internal view returns (bytes memory data) {
        uint256 size = pointer.code.length;
        if (size == 0) revert BadPointer(pointer);
        data = new bytes(size - 1);
        assembly ("memory-safe") {
            extcodecopy(pointer, add(data, 32), 1, sub(size, 1))
        }
    }
}
