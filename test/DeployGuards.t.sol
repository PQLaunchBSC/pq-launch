// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {Deploy} from "../script/Deploy.s.sol";
import {TokenFactory} from "../src/TokenFactory.sol";
import {RevenueTakeover} from "../src/RevenueTakeover.sol";
import {TaxDistributorDeployer} from "../src/TaxDistributor.sol";

/// @notice Pass 22 deploy-script guards. Every case must revert before
/// broadcasting: mainnet test-key hash, non-0/1 flag values, mainnet
/// economics drifting from CC's parameters, swapped Pancake/WBNB.
/// One sequential test function: vm.setEnv mutates process env, so
/// parallel test functions would race each other's configuration.
contract MockWbnb {
    function symbol() external pure returns (string memory) {
        return "WBNB";
    }

    function decimals() external pure returns (uint8) {
        return 18;
    }
}

contract MockPancakeFactory {
    function getPair(address, address) external pure returns (address) {
        return address(0);
    }
}

contract DeployGuardsTest is Test {
    string internal constant TEST_HASH =
        "0x487c336e0d565589a64585bb6f9d2edb7698ec52411e1268c1422bd39b8cc3bf";
    string internal constant OTHER_HASH =
        "0x1111111111111111111111111111111111111111111111111111111111111111";

    function _baseEnv() internal {
        vm.setEnv("TOKEN_FACTORY", "0x0000000000000000000000000000000000000000");
        vm.setEnv("DEPLOY_FULL_STACK", "0");
        vm.setEnv("ALLOW_MAINNET", "0");
    }

    function _fullStackEnv(address pancake, address wbnb, string memory virtualReserve) internal {
        vm.setEnv("DEPLOY_FULL_STACK", "1");
        vm.setEnv("PLATFORM_ADDRESS", "0x000000000000000000000000000000000000bEEF");
        vm.setEnv("PANCAKE_FACTORY", vm.toString(pancake));
        vm.setEnv("WBNB", vm.toString(wbnb));
        vm.setEnv("LP_RECIPIENT", "0x000000000000000000000000000000000000dEaD");
        vm.setEnv("VIRTUAL_BNB_RESERVE_WEI", virtualReserve);
        vm.setEnv("GRADUATION_THRESHOLD_WEI", "16000000000000000000");
        vm.setEnv("TOKENS_FOR_SALE_BPS", "8500");
        vm.setEnv("CREATOR_SHARE_BPS", "7000");
    }

    function test_deployGuards() public {
        _baseEnv();
        vm.setEnv("AUTHORITY_PK_HASH", TEST_HASH);
        vm.setEnv("ALLOW_MAINNET", "1");
        vm.chainId(56);
        Deploy deploy = new Deploy();
        vm.expectRevert(
            bytes("AUTHORITY_PK_HASH is the public test authority key: anyone could sign mainnet permits")
        );
        deploy.run();

        _baseEnv();
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.setEnv("DEPLOY_FULL_STACK", "true");
        vm.chainId(97);
        
        vm.expectRevert(bytes("DEPLOY_FULL_STACK must be exactly 0 or 1"));
        deploy.run();

        _baseEnv();
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.setEnv("ALLOW_MAINNET", "1");
        _fullStackEnv(address(new MockPancakeFactory()), address(new MockWbnb()), "50000000000000000000");
        vm.chainId(56);
        
        vm.expectRevert(bytes("mainnet VIRTUAL_BNB_RESERVE_WEI must be 5 BNB (CC parameters)"));
        deploy.run();

        _baseEnv();
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.setEnv("ALLOW_MAINNET", "1");
        // Swapped: pancake slot holds the WBNB mock and vice versa.
        _fullStackEnv(address(new MockWbnb()), address(new MockPancakeFactory()), "5000000000000000000");
        vm.chainId(56);
        
        vm.expectRevert(bytes("PANCAKE_FACTORY does not answer getPair (swapped with WBNB?)"));
        deploy.run();

        // Pass 31: TOKEN_FACTORY mode must not burn the permit's
        // one-time consumer on a Launchpad the factory will never
        // accept (its launchpad slot is already wired elsewhere),
        // and on mainnet the external factory must carry CC's
        // economics exactly like full-stack mode enforces.
        TokenFactory wiredFactory = _externalFactory(5 ether);
        wiredFactory.setLaunchpad(address(new MockPancakeFactory()));
        _baseEnv();
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.setEnv("TOKEN_FACTORY", vm.toString(address(wiredFactory)));
        vm.chainId(97);
        vm.expectRevert(
            bytes("TOKEN_FACTORY launchpad already set: this Launchpad could never create tokens")
        );
        deploy.run();

        TokenFactory wrongEconomics = _externalFactory(6 ether);
        _baseEnv();
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.setEnv("ALLOW_MAINNET", "1");
        vm.setEnv("TOKEN_FACTORY", vm.toString(address(wrongEconomics)));
        vm.chainId(56);
        vm.expectRevert(bytes("mainnet TOKEN_FACTORY virtualBnbReserve must be 5 BNB (CC parameters)"));
        deploy.run();
    }

    function _externalFactory(uint256 virtualReserve) internal returns (TokenFactory) {
        return new TokenFactory(
            address(0xbeef),
            7_000,
            virtualReserve,
            16 ether,
            8_500,
            address(new MockPancakeFactory()),
            address(new MockWbnb()),
            address(0xdead),
            address(new RevenueTakeover()),
            address(new TaxDistributorDeployer())
        );
    }
}
