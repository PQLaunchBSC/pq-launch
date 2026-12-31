// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {Deploy} from "../script/Deploy.s.sol";
import {TokenFactory} from "../src/TokenFactory.sol";
import {LaunchPermit} from "../src/LaunchPermit.sol";
import {Launchpad} from "../src/Launchpad.sol";
import {ISigVerifier} from "../src/ISigVerifier.sol";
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
        vm.setEnv("EXPECTED_PLATFORM_ADDRESS", "0x0000000000000000000000000000000000000000");
        vm.setEnv("EXPECTED_LP_RECIPIENT", "0x0000000000000000000000000000000000000000");
        vm.setEnv("EXPECTED_FACTORY_DEPLOYER", "0x0000000000000000000000000000000000000000");
    }

    function _expectedExternalEnv() internal {
        // _externalFactory: platform 0xbeef, LP 0xdead, deployer = this
        // test contract.
        vm.setEnv("EXPECTED_PLATFORM_ADDRESS", "0x000000000000000000000000000000000000bEEF");
        vm.setEnv("EXPECTED_LP_RECIPIENT", "0x000000000000000000000000000000000000dEaD");
        vm.setEnv("EXPECTED_FACTORY_DEPLOYER", vm.toString(address(this)));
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
        // Pass 38 wiring cross-check: only a Launchpad bound to this
        // factory can be wired in.
        LaunchPermit wiredPermit =
            new LaunchPermit(ISigVerifier(address(new MockWbnb())), keccak256("wired"));
        wiredFactory.setLaunchpad(address(new Launchpad(wiredPermit, wiredFactory)));
        _baseEnv();
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.setEnv("TOKEN_FACTORY", vm.toString(address(wiredFactory)));
        vm.chainId(97);
        vm.expectRevert(
            bytes("TOKEN_FACTORY launchpad already set: this Launchpad could never create tokens")
        );
        deploy.run();

        TokenFactory wrongEconomics = _externalFactory(6 ether);
        // Pass 39: takeover wiring is probed before economics, so wire
        // it to reach the economics guard this case targets.
        RevenueTakeover(wrongEconomics.takeover()).setFactory(address(wrongEconomics));
        _baseEnv();
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.setEnv("ALLOW_MAINNET", "1");
        vm.setEnv("TOKEN_FACTORY", vm.toString(address(wrongEconomics)));
        vm.chainId(56);
        vm.expectRevert(bytes("mainnet TOKEN_FACTORY virtualBnbReserve must be 5 BNB (CC parameters)"));
        deploy.run();

        // Pass 39: guards that previously had no regression test, plus
        // mode-b wiring/identity pins. Zero hash, unexpected chain,
        // malformed ALLOW_MAINNET off mainnet, mutual exclusion, and
        // a non-contract TOKEN_FACTORY all revert pre-broadcast.
        _baseEnv();
        vm.setEnv("AUTHORITY_PK_HASH", "0x0000000000000000000000000000000000000000000000000000000000000000");
        vm.chainId(97);
        vm.expectRevert(bytes("AUTHORITY_PK_HASH is zero"));
        deploy.run();

        _baseEnv();
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.chainId(1);
        vm.expectRevert(
            bytes("unexpected chain: only BSC Chapel (97), anvil (31337), or BSC mainnet (56 + ALLOW_MAINNET=1)")
        );
        deploy.run();

        _baseEnv();
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.setEnv("ALLOW_MAINNET", "true");
        vm.chainId(97);
        vm.expectRevert(bytes("ALLOW_MAINNET must be exactly 0 or 1"));
        deploy.run();

        _baseEnv();
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.chainId(56);
        vm.expectRevert(bytes("mainnet blocked: set ALLOW_MAINNET=1 only with CC approval"));
        deploy.run();

        TokenFactory anyFactory = _externalFactory(5 ether);
        _baseEnv();
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.setEnv("DEPLOY_FULL_STACK", "1");
        vm.setEnv("TOKEN_FACTORY", vm.toString(address(anyFactory)));
        vm.chainId(97);
        vm.expectRevert(bytes("DEPLOY_FULL_STACK and TOKEN_FACTORY are mutually exclusive"));
        deploy.run();

        _baseEnv();
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.setEnv("TOKEN_FACTORY", "0x000000000000000000000000000000000000bEEF");
        vm.chainId(97);
        vm.expectRevert(bytes("TOKEN_FACTORY is not a contract"));
        deploy.run();

        // Mode b, mainnet: correct economics but takeover never wired
        // back to the factory -> governance would be bricked.
        TokenFactory unwiredTakeover = _externalFactory(5 ether);
        _baseEnv();
        _expectedExternalEnv();
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.setEnv("ALLOW_MAINNET", "1");
        vm.setEnv("TOKEN_FACTORY", vm.toString(address(unwiredTakeover)));
        vm.chainId(56);
        vm.expectRevert(
            bytes("TOKEN_FACTORY takeover is not wired back to this factory (call takeover.setFactory first)")
        );
        deploy.run();

        // Wired takeover, but platform expectation mismatched (copied
        // factory with someone else's platform) -> refused.
        TokenFactory goodFactory = _externalFactory(5 ether);
        RevenueTakeover(goodFactory.takeover()).setFactory(address(goodFactory));
        _baseEnv();
        _expectedExternalEnv();
        vm.setEnv("EXPECTED_PLATFORM_ADDRESS", "0x000000000000000000000000000000000000CAFE");
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.setEnv("ALLOW_MAINNET", "1");
        vm.setEnv("TOKEN_FACTORY", vm.toString(address(goodFactory)));
        vm.chainId(56);
        vm.expectRevert(bytes("mainnet TOKEN_FACTORY platform != EXPECTED_PLATFORM_ADDRESS"));
        deploy.run();

        // Positive mainnet mode b: everything pinned and wired.
        _baseEnv();
        _expectedExternalEnv();
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.setEnv("ALLOW_MAINNET", "1");
        vm.setEnv("TOKEN_FACTORY", vm.toString(address(goodFactory)));
        vm.chainId(56);
        (,, address permitAddr, address launchpadAddr, address factoryAddr,,) = deploy.run();
        assertEq(factoryAddr, address(goodFactory));
        assertTrue(launchpadAddr != address(0));
        assertEq(LaunchPermit(permitAddr).consumer(), launchpadAddr);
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
