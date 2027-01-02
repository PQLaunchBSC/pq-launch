// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {BondingCurve} from "./BondingCurve.sol";
import {TaxToken} from "./TaxToken.sol";

/// @notice Deployment seam for BondingCurve + TaxToken (pass 51).
/// TokenFactory embeds the creation code of everything it `new`s;
/// distributor creation already moved to TaxDistributorDeployer for
/// EIP-170, but curve + token creation stayed in the factory and the
/// pass-50 setLaunchpad collision checks pushed its runtime to
/// 25,098 B — 522 B over the 24,576 B limit, so the whole stack had
/// become undeployable while `forge test` (which does not enforce
/// EIP-170 on test deployments) stayed green. Curve + token creation
/// now lives in this standalone deployer and the factory only calls
/// it, then verifies the returned contracts' immutable config before
/// wiring them (same pattern as the distributor check, pass 38).
/// `deploy` is permissionless by design: a curve/token pair is inert
/// until the named factory initializes the curve (factory-only) and
/// registers the pair; the token's whole supply sits in its curve,
/// which cannot trade uninitialized, so rogue deployments cannot
/// collect tax from, or be voted on for, any launched token.
interface ILaunchDeployer {
    function deploy(
        address factory,
        uint256 virtualBnbReserve,
        uint256 tokensForSale,
        uint256 graduationThreshold,
        string calldata name,
        string calldata symbol,
        uint256 totalSupply,
        address creator,
        address distributor
    ) external returns (BondingCurve curve, TaxToken token);
}

contract LaunchDeployer is ILaunchDeployer {
    function deploy(
        address factory,
        uint256 virtualBnbReserve,
        uint256 tokensForSale,
        uint256 graduationThreshold,
        string calldata name,
        string calldata symbol,
        uint256 totalSupply,
        address creator,
        address distributor
    ) external returns (BondingCurve curve, TaxToken token) {
        curve = new BondingCurve(factory, virtualBnbReserve, tokensForSale, graduationThreshold);
        token = new TaxToken(name, symbol, totalSupply, creator, address(curve), factory, distributor);
    }
}
