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
import {LaunchDeployer} from "../src/LaunchDeployer.sol";
import {VerifierKernels} from "../src/VerifierKernels.sol";
import {MATRIX65_HASH} from "../vendor-verity/src/ZKNOX_matrix65.sol";
import {FUSED65_HASH} from "../vendor-verity/src/ZKNOX_fused65.sol";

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

/// @notice Lookalike TokenFactory: answers every getter the deploy
/// script probes with the expected values, from different bytecode.
/// Only the EXPECTED_FACTORY_CODEHASH pin can tell it apart.
contract MockLookalikeFactory {
    address public launchpad;
    address public deployer;
    address public platform;
    address public lpRecipient;
    address public pancakeFactory;
    address public wbnb;
    address public takeover;
    address public distributorDeployer;
    address public launchDeployer;
    uint256 public virtualBnbReserve;
    uint256 public graduationThreshold;
    uint256 public tokensForSaleBps;
    uint256 public creatorShareBps;

    constructor(
        address platform_,
        address lpRecipient_,
        address pancakeFactory_,
        address wbnb_,
        address takeover_,
        address distributorDeployer_,
        address launchDeployer_
    ) {
        deployer = msg.sender;
        platform = platform_;
        lpRecipient = lpRecipient_;
        pancakeFactory = pancakeFactory_;
        wbnb = wbnb_;
        takeover = takeover_;
        distributorDeployer = distributorDeployer_;
        launchDeployer = launchDeployer_;
        virtualBnbReserve = 5 ether;
        graduationThreshold = 16 ether;
        tokensForSaleBps = 8_500;
        creatorShareBps = 7_000;
    }
}

contract DeployGuardsTest is Test {
    string internal constant TEST_HASH =
        "0x487c336e0d565589a64585bb6f9d2edb7698ec52411e1268c1422bd39b8cc3bf";
    string internal constant OTHER_HASH =
        "0x1111111111111111111111111111111111111111111111111111111111111111";
    // Pass 54 canonical BSC mainnet pins (mirrors Deploy.s.sol).
    address internal constant BSC_PANCAKE_FACTORY = 0xcA143Ce32Fe78f1f7019d7d551a6402fC5350c73;
    address internal constant BSC_WBNB = 0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c;

    function _baseEnv() internal {
        vm.setEnv("TOKEN_FACTORY", "0x0000000000000000000000000000000000000000");
        vm.setEnv("DEPLOY_FULL_STACK", "0");
        vm.setEnv("ALLOW_MAINNET", "0");
        vm.setEnv("EXPECTED_PLATFORM_ADDRESS", "0x0000000000000000000000000000000000000000");
        vm.setEnv("EXPECTED_LP_RECIPIENT", "0x0000000000000000000000000000000000000000");
        vm.setEnv("EXPECTED_FACTORY_DEPLOYER", "0x0000000000000000000000000000000000000000");
        vm.setEnv(
            "EXPECTED_FACTORY_CODEHASH", "0x0000000000000000000000000000000000000000000000000000000000000000"
        );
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
        // Pass 54: the canonical-address pin refuses it before the
        // interface probes (a lookalike answering getPair would have
        // passed those).
        _fullStackEnv(address(new MockWbnb()), address(new MockPancakeFactory()), "5000000000000000000");
        vm.chainId(56);

        vm.expectRevert(
            bytes("mainnet PANCAKE_FACTORY must be the canonical PancakeSwap V2 factory")
        );
        deploy.run();

        // Pass 54: canonical pancake but a non-canonical WBNB (mock
        // code etched at the canonical factory address so only the
        // WBNB pin can refuse).
        vm.etch(BSC_PANCAKE_FACTORY, address(new MockPancakeFactory()).code);
        vm.etch(BSC_WBNB, address(new MockWbnb()).code);
        _baseEnv();
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.setEnv("ALLOW_MAINNET", "1");
        _fullStackEnv(BSC_PANCAKE_FACTORY, address(new MockWbnb()), "5000000000000000000");
        vm.chainId(56);
        vm.expectRevert(bytes("mainnet WBNB must be the canonical WBNB"));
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

        // Pass 52: mode b platform colliding with the ML-DSA
        // precompile (same trap class as helper/verifier/permit/
        // launchpad, which mode b previously never checked) is
        // refused instead of burning the consumer on a stack whose
        // platform share would lock forever. Pass 53 moved the
        // refusal into the factory constructor itself, so such a
        // factory can no longer be deployed at all; the deploy
        // script check remains for pre-pass-53 external factories.
        address mockPancake = address(new MockPancakeFactory());
        address mockWbnb = address(new MockWbnb());
        address mockTakeover = address(new RevenueTakeover());
        address mockDistDeployer = address(new TaxDistributorDeployer());
        address mockLaunchDeployer = address(new LaunchDeployer());
        vm.expectRevert(TokenFactory.InvalidParams.selector);
        new TokenFactory(
            address(0x71),
            7_000,
            5 ether,
            16 ether,
            8_500,
            mockPancake,
            mockWbnb,
            address(0xdead),
            mockTakeover,
            mockDistDeployer,
            mockLaunchDeployer
        );

        // Pass 54: mode b with everything else pinned but a
        // non-canonical (mock) pancake factory / WBNB is refused
        // before the consumer burns.
        _baseEnv();
        _expectedExternalEnv();
        vm.setEnv("EXPECTED_TAKEOVER", vm.toString(goodFactory.takeover()));
        vm.setEnv("EXPECTED_DISTRIBUTOR_DEPLOYER", vm.toString(goodFactory.distributorDeployer()));
        vm.setEnv("EXPECTED_LAUNCH_DEPLOYER", vm.toString(goodFactory.launchDeployer()));
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.setEnv("ALLOW_MAINNET", "1");
        vm.setEnv("TOKEN_FACTORY", vm.toString(address(goodFactory)));
        vm.chainId(56);
        vm.expectRevert(
            bytes("mainnet TOKEN_FACTORY pancakeFactory must be the canonical PancakeSwap V2 factory")
        );
        deploy.run();

        // Positive mainnet mode b: everything pinned and wired, with
        // the canonical pancake/WBNB addresses (mock code etched
        // there above, pass 54).
        TokenFactory canonicalFactory = _canonicalExternalFactory();
        RevenueTakeover(canonicalFactory.takeover()).setFactory(address(canonicalFactory));
        _baseEnv();
        _expectedExternalEnv();
        // Pass 51 identity pins for takeover / deployers.
        vm.setEnv("EXPECTED_TAKEOVER", vm.toString(canonicalFactory.takeover()));
        vm.setEnv("EXPECTED_DISTRIBUTOR_DEPLOYER", vm.toString(canonicalFactory.distributorDeployer()));
        vm.setEnv("EXPECTED_LAUNCH_DEPLOYER", vm.toString(canonicalFactory.launchDeployer()));
        vm.setEnv("EXPECTED_FACTORY_CODEHASH", vm.toString(address(canonicalFactory).codehash));
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.setEnv("ALLOW_MAINNET", "1");
        vm.setEnv("TOKEN_FACTORY", vm.toString(address(canonicalFactory)));
        vm.chainId(56);
        (
            ,,
            address permitAddr,
            address launchpadAddr,
            address factoryAddr,
            address takeoverAddr,
            address distributorDeployerAddr,
            address launchDeployerAddr
        ) = deploy.run();
        assertEq(factoryAddr, address(canonicalFactory));
        assertTrue(launchpadAddr != address(0));
        assertEq(LaunchPermit(permitAddr).consumer(), launchpadAddr);
        // Pass 52: mode b returns the external factory's real
        // takeover/deployers, not zeros.
        assertEq(takeoverAddr, canonicalFactory.takeover());
        assertEq(distributorDeployerAddr, canonicalFactory.distributorDeployer());
        assertEq(launchDeployerAddr, canonicalFactory.launchDeployer());

        // Codehash pin: a lookalike factory answering every getter
        // with the expected values (economics, identities, wired
        // takeover) but running different bytecode must not receive
        // the permit's one-time consumer on mainnet. Pinning the
        // real factory's codehash refuses it; pinning its own
        // codehash passes, proving the pin compares bytecode, not
        // getter answers.
        RevenueTakeover lookalikeTakeover = new RevenueTakeover();
        MockLookalikeFactory lookalike = new MockLookalikeFactory(
            address(0xbeef),
            address(0xdead),
            BSC_PANCAKE_FACTORY,
            BSC_WBNB,
            address(lookalikeTakeover),
            address(new TaxDistributorDeployer()),
            address(new LaunchDeployer())
        );
        lookalikeTakeover.setFactory(address(lookalike));
        _baseEnv();
        _expectedExternalEnv();
        vm.setEnv("EXPECTED_TAKEOVER", vm.toString(address(lookalikeTakeover)));
        vm.setEnv("EXPECTED_DISTRIBUTOR_DEPLOYER", vm.toString(lookalike.distributorDeployer()));
        vm.setEnv("EXPECTED_LAUNCH_DEPLOYER", vm.toString(lookalike.launchDeployer()));
        vm.setEnv("EXPECTED_FACTORY_CODEHASH", vm.toString(address(canonicalFactory).codehash));
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        vm.setEnv("ALLOW_MAINNET", "1");
        vm.setEnv("TOKEN_FACTORY", vm.toString(address(lookalike)));
        vm.chainId(56);
        vm.expectRevert(
            bytes(
                "mainnet TOKEN_FACTORY codehash != EXPECTED_FACTORY_CODEHASH (lookalike factory?)"
            )
        );
        deploy.run();

        vm.setEnv("EXPECTED_FACTORY_CODEHASH", vm.toString(address(lookalike).codehash));
        (,, address permit3, address launchpad3, address factory3,,,) = deploy.run();
        assertEq(factory3, address(lookalike));
        assertTrue(launchpad3 != address(0));
        assertEq(LaunchPermit(permit3).consumer(), launchpad3);

        // Pass 51: positive full-stack run. Every earlier full-stack
        // case reverted pre-broadcast, so nothing proved the stack
        // still deploys end to end — which is how the factory
        // silently grew past EIP-170 (25,098 B) in pass 50. Run the
        // whole mode-c deployment on anvil chain id and pin sizes.
        _baseEnv();
        vm.setEnv("AUTHORITY_PK_HASH", OTHER_HASH);
        _fullStackEnv(address(new MockPancakeFactory()), address(new MockWbnb()), "5000000000000000000");
        vm.chainId(31_337);
        (
            address helperAddr,
            address verifierAddr,
            address permit2,
            address launchpad2,
            address factory2,
            address takeover2,
            address distributorDeployer2,
            address launchDeployer2
        ) = deploy.run();
        assertTrue(helperAddr != address(0) && verifierAddr != address(0));
        // Pass 59: the script now pins kernel identity by codehash,
        // not mere code existence; the positive run above already
        // passed that check, and the derived addresses carry exactly
        // the vendor kernel hashes.
        assertEq(VerifierKernels.kernelAddress(verifierAddr, 1).codehash, MATRIX65_HASH);
        assertEq(VerifierKernels.kernelAddress(verifierAddr, 2).codehash, FUSED65_HASH);
        assertTrue(permit2 != address(0) && launchpad2 != address(0) && factory2 != address(0));
        assertTrue(takeover2 != address(0) && distributorDeployer2 != address(0));
        assertTrue(launchDeployer2 != address(0));
        assertLe(factory2.code.length, 24_576);
        assertLe(launchDeployer2.code.length, 24_576);
        assertEq(TokenFactory(factory2).launchDeployer(), launchDeployer2);
        assertEq(TokenFactory(factory2).launchpad(), launchpad2);
        assertEq(LaunchPermit(permit2).consumer(), launchpad2);
        assertEq(RevenueTakeover(takeover2).factory(), factory2);
    }

    /// Pass 54: external factory wired to the canonical mainnet
    /// pancake/WBNB addresses (mock code etched there in the test).
    function _canonicalExternalFactory() internal returns (TokenFactory) {
        return new TokenFactory(
            address(0xbeef),
            7_000,
            5 ether,
            16 ether,
            8_500,
            BSC_PANCAKE_FACTORY,
            BSC_WBNB,
            address(0xdead),
            address(new RevenueTakeover()),
            address(new TaxDistributorDeployer()),
            address(new LaunchDeployer())
        );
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
            address(new TaxDistributorDeployer()),
            address(new LaunchDeployer())
        );
    }
}
