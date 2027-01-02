// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {LaunchPermit} from "./LaunchPermit.sol";

/// @notice Seam for the actual token creation. How tokens are allocated,
/// whether a liquidity pool is created, and any platform fee are product
/// decisions still pending (see docs/LAUNCHPAD_DESIGN.md); this interface
/// lets the permit/atomicity logic be built and tested without pre-deciding
/// them. A production factory must create a minimal BEP-20 (no owner mint,
/// pause, or blacklist) minting exactly `params.totalSupply` per the
/// allocation rule CC chooses.
interface ITokenFactory {
    function createToken(LaunchPermit.LaunchParams calldata params) external returns (address token);
}

/// @notice Read-only BEP-20 metadata Launchpad checks on the factory's
/// returned token before recording it as launched. Declared `view`, so the
/// compiler issues STATICCALLs: a hostile/buggy token cannot mutate state
/// (or reenter with effects) while being inspected.
interface ILaunchedToken {
    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function totalSupply() external view returns (uint256);
}

/// @title Launchpad (prototype)
/// @notice Atomically binds ML-DSA-65 permit consumption to token creation:
/// one transaction checks the parameters against the signed permit, burns
/// the permit via LaunchPermit, and creates the token. Any failure reverts
/// the whole transaction, so a permit can never be burned without the token
/// being created, and parameters can never be swapped after signing.
///
/// Wiring: deploy LaunchPermit, deploy Launchpad(permit, factory), then
/// call permit.setConsumer(address(launchpad)) once. Until that last step,
/// launch() reverts inside consumePermit (NotLauncher), which is the safe
/// default.
///
/// Status: prototype for local testing only. Not deployed anywhere; token
/// allocation / pool / fee decisions are pending CC approval, and the
/// upstream ML-DSA verifier is unaudited (see NOTICE.md).
contract Launchpad {
    /// @notice Smallest launchable total supply (pass 54). The old
    /// floor of 2 (issuance layer: 3) let dust supplies launch whose
    /// curve could never graduate: at supply 3 / 85% for sale the
    /// curve holds 2 token-wei, a partial buy leaves 1, and every
    /// later buy quote floors to 0 before the 16 BNB threshold is
    /// reached — buyer BNB sits in a curve that can neither graduate
    /// nor seed its pool. 1e21 (1,000 whole tokens) keeps the
    /// for-sale reserve orders of magnitude above the point where
    /// buy quotes floor to zero at CC's parameters (5 BNB virtual /
    /// 16 BNB graduation / 8500 bps: graduation needs
    /// tokensForSale >= (5+16)^2/5 BNB-wei ~= 8.82e19, i.e. supply
    /// >= ~1.04e20; TokenFactory enforces that derived bound for
    /// whatever economics it was deployed with). The issuance layer
    /// must mirror this floor so it never signs a permit whose
    /// launch must revert here.
    uint256 public constant MIN_TOTAL_SUPPLY = 1e21;
    /// @notice Largest launchable total supply (BondingCurve cap).
    uint256 public constant MAX_TOTAL_SUPPLY = 1e30;

    LaunchPermit public immutable permitContract;
    ITokenFactory public immutable factory;

    /// @notice launchParamsHash -> created token. address(1) is a transient
    /// sentinel set before the factory call so a reentrant factory cannot
    /// launch the same parameter set twice; it never survives the tx.
    mapping(bytes32 launchParamsHash => address token) public tokenOf;

    /// @notice Every token this Launchpad has launched. A factory returning
    /// the same token for a second parameter set is rejected, so one token
    /// can never be presented as the product of two different permits.
    mapping(address token => bool launched) public isLaunchedToken;

    uint256 private _entered;

    event Launched(
        address indexed token, address indexed creator, bytes32 indexed launchParamsHash, uint256 nonce
    );

    error ZeroAddress();
    error NotContract(address account);
    error InvalidParams();
    error NotCreator(address caller, address creator);
    error CreatorLauncherMismatch(address creator, address launcher);
    error ParamsHashMismatch(bytes32 paramsHash, bytes32 permitHash);
    error AlreadyLaunched(bytes32 launchParamsHash, address token);
    error FactoryReturnedZero();
    error FactoryReturnedNonContract(address token);
    error FactoryReturnedDuplicateToken(address token);
    error FactoryReturnedSystemContract(address token);
    error FactoryReturnedInvalidToken(address token);
    error TokenMetadataMismatch(address token);
    error TokenSupplyMismatch(address token, uint256 expected, uint256 actual);
    error Reentrant();

    constructor(LaunchPermit permitContract_, ITokenFactory factory_) {
        if (address(permitContract_) == address(0) || address(factory_) == address(0)) {
            revert ZeroAddress();
        }
        if (address(permitContract_).code.length == 0) {
            revert NotContract(address(permitContract_));
        }
        if (address(factory_).code.length == 0) revert NotContract(address(factory_));
        permitContract = permitContract_;
        factory = factory_;
    }

    /// @notice Launch a token authorized by an ML-DSA-65 permit.
    /// @param authorityPk Authority public key blob pinned in LaunchPermit
    /// (38,112-byte expanded key for the pure-contract verifier).
    /// @param params Launch parameters; must hash to permit.launchParamsHash
    /// and have creator == permit.launcher == msg.sender.
    /// @param permit The signed permit (launcher, params hash, nonce, expiry).
    /// @param signature ML-DSA-65 signature over permitContract.permitDigest(permit).
    function launch(
        bytes calldata authorityPk,
        LaunchPermit.LaunchParams calldata params,
        LaunchPermit.Permit calldata permit,
        bytes calldata signature
    ) external returns (address token) {
        if (_entered != 0) revert Reentrant();
        _entered = 1;

        // Sanity floor, checked before the permit is burned: even a signed
        // permit should not launch a nameless or zero-supply token.
        // Pass 38 bounds: name/symbol byte caps mirror the issuance
        // layer's code-point caps at worst-case UTF-8 width (64/16
        // chars), and supply is capped at the curve's 1e30 maximum —
        // past it the launch only reverts deep inside factory wiring
        // after burning deployment gas. Pass 54 raised the supply
        // floor from 2 to MIN_TOTAL_SUPPLY: a dust supply's curve
        // quotes floor to zero before graduation, trapping buyer BNB
        // in a curve that can never seed its pool (see constant).
        if (
            bytes(params.name).length == 0 || bytes(params.name).length > 256
                || bytes(params.symbol).length == 0 || bytes(params.symbol).length > 64
                || params.totalSupply < MIN_TOTAL_SUPPLY || params.totalSupply > MAX_TOTAL_SUPPLY
        ) revert InvalidParams();
        if (msg.sender != params.creator) revert NotCreator(msg.sender, params.creator);
        if (params.creator != permit.launcher) {
            revert CreatorLauncherMismatch(params.creator, permit.launcher);
        }
        bytes32 paramsHash = permitContract.hashLaunchParams(params);
        if (paramsHash != permit.launchParamsHash) {
            revert ParamsHashMismatch(paramsHash, permit.launchParamsHash);
        }
        address existing = tokenOf[paramsHash];
        if (existing != address(0)) revert AlreadyLaunched(paramsHash, existing);

        // Burn the permit first: if the factory reverts, the whole tx
        // reverts and the nonce is restored. Sentinel blocks same-params
        // reentry through a hostile/buggy factory.
        tokenOf[paramsHash] = address(1);
        permitContract.consumePermit(authorityPk, permit, signature);

        token = factory.createToken(params);
        if (token == address(0)) revert FactoryReturnedZero();
        // Also covers the address(1) sentinel: a factory returning an EOA
        // (or the sentinel itself) must not be recorded as a launched token.
        if (token.code.length == 0) revert FactoryReturnedNonContract(token);
        if (isLaunchedToken[token]) revert FactoryReturnedDuplicateToken(token);
        // The launchpad/permit/factory/verifier themselves have code and are
        // not in isLaunchedToken, so without this a buggy factory could get
        // a system contract recorded as the launched "token".
        if (
            token == address(this) || token == address(permitContract)
                || token == address(factory) || token == address(permitContract.verifier())
        ) revert FactoryReturnedSystemContract(token);
        // The permit authorizes exact parameters, so the created token must
        // actually carry them: a factory returning a pre-existing or
        // mis-minted token (wrong name/symbol/supply) must not consume the
        // permit. Allocation (who holds the supply) is deliberately not
        // checked here — that rule is still pending CC's decision.
        _validateToken(token, params);
        isLaunchedToken[token] = true;
        tokenOf[paramsHash] = token;

        _entered = 0;
        emit Launched(token, params.creator, paramsHash, permit.nonce);
    }

    /// @notice Revert unless `token` reports exactly the permitted
    /// name/symbol/totalSupply. Any failure reverts the whole launch, so
    /// the permit nonce is restored and the launch can be retried once the
    /// factory is fixed. A token missing the BEP-20 metadata views (or
    /// returning malformed data) is rejected as invalid rather than
    /// bubbling up an opaque decode error.
    function _validateToken(address token, LaunchPermit.LaunchParams calldata params) private view {
        try ILaunchedToken(token).totalSupply() returns (uint256 supply) {
            if (supply != params.totalSupply) {
                revert TokenSupplyMismatch(token, params.totalSupply, supply);
            }
        } catch {
            revert FactoryReturnedInvalidToken(token);
        }
        try ILaunchedToken(token).name() returns (string memory tokenName) {
            if (keccak256(bytes(tokenName)) != keccak256(bytes(params.name))) {
                revert TokenMetadataMismatch(token);
            }
        } catch {
            revert FactoryReturnedInvalidToken(token);
        }
        try ILaunchedToken(token).symbol() returns (string memory tokenSymbol) {
            if (keccak256(bytes(tokenSymbol)) != keccak256(bytes(params.symbol))) {
                revert TokenMetadataMismatch(token);
            }
        } catch {
            revert FactoryReturnedInvalidToken(token);
        }
    }
}
