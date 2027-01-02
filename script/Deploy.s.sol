// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Script, console2} from "forge-std/Script.sol";
import {ZKNOX_dilithium65} from "../vendor-verity/src/ZKNOX_dilithium65.sol";
import {MATRIX65_HASH} from "../vendor-verity/src/ZKNOX_matrix65.sol";
import {FUSED65_HASH} from "../vendor-verity/src/ZKNOX_fused65.sol";
import {ISigVerifier} from "../src/ISigVerifier.sol";
import {LaunchPermit} from "../src/LaunchPermit.sol";
import {Launchpad, ITokenFactory} from "../src/Launchpad.sol";
import {TokenFactory} from "../src/TokenFactory.sol";
import {RevenueTakeover} from "../src/RevenueTakeover.sol";
import {TaxDistributorDeployer} from "../src/TaxDistributor.sol";
import {LaunchDeployer} from "../src/LaunchDeployer.sol";
import {VerifierKernels} from "../src/VerifierKernels.sol";

/// @notice Route B (CC's decision): pure-contract ML-DSA-65 verification.
/// Deploys, in order:
///   1. the Keccak-f[1600] helper (vendored init code; the verifier pins its
///      runtime codehash, so any other bytecode makes step 2 revert),
///   2. ZKNOX_dilithium65 (stateless verifier; creates its own kernels),
///   3. LaunchPermit pinned to keccak256(expanded authority public key),
///   4. optionally the launch stack (see modes below).
///
/// Modes for step 4 (mutually exclusive):
///   a. Neither env set: only steps 1-3; the permit stays consumer-less
///      (launchers can still consume directly; the deployer may wire a
///      Launchpad later, exactly once).
///   b. TOKEN_FACTORY=<address of an already-deployed ITokenFactory>:
///      deploy Launchpad against it and register it as the permit's
///      one-time consumer in the same run. The factory is probed
///      before broadcasting (pass 31): if it exposes launchpad()
///      already wired elsewhere the run reverts instead of burning
///      the consumer on a Launchpad that could never create tokens,
///      and on mainnet its economics must match CC's parameters
///      exactly like full-stack mode, its identity-bearing config
///      must match the EXPECTED_* env pins, and its runtime
///      codehash must match EXPECTED_FACTORY_CODEHASH (getter
///      probes alone cannot tell our factory from a lookalike
///      answering the same values from different bytecode). Note
///      the script cannot call factory.setLaunchpad itself (only
///      the factory's deployer may), so that one wiring step
///      remains the operator's —
///      the run logs it loudly.
///   c. DEPLOY_FULL_STACK=1: deploy the whole item-1/1.5 stack in this run —
///      RevenueTakeover + TaxDistributorDeployer + LaunchDeployer ->
///      TokenFactory ->
///      takeover.setFactory(factory) -> Launchpad -> factory.setLaunchpad
///      -> permit.setConsumer(launchpad). Every wiring step is one-time and
///      irreversible, so all config is validated before broadcasting.
///
/// Required env:
///   AUTHORITY_PK_HASH  0x… keccak256 of the 38,112-byte expanded ML-DSA-65
///                      authority public key (never the test fixture hash on
///                      a real deployment).
/// Full-stack env (mode c; economics are CC's call, nothing is preset here
/// except the tax split CC already fixed):
///   PLATFORM_ADDRESS         platform side of the tax split
///   PANCAKE_FACTORY          PancakeSwap V2 factory (must be a contract;
///                            on mainnet pinned to the canonical address,
///                            pass 54 — same for an external factory)
///   WBNB                     WBNB token (must be a contract; mainnet
///                            pinned to canonical WBNB, pass 54)
///   LP_RECIPIENT             where graduation LP tokens are minted
///                            (burn/locker)
///   VIRTUAL_BNB_RESERVE_WEI  virtual BNB reserve per curve, in wei
///   GRADUATION_THRESHOLD_WEI real BNB per curve that triggers graduation
///   TOKENS_FOR_SALE_BPS      share of supply sold on the curve, 1..9999
///   CREATOR_SHARE_BPS        optional; defaults to 7000 (70% creator /
///                            30% platform, TokenFactory.DEFAULT_CREATOR_
///                            SHARE_BPS, decided by CC on 2026-12-27). Any
///                            other value is logged loudly.
/// Safety: chain allowlist (pass 13). Only BSC Chapel testnet (97) and
/// local anvil (31337) deploy by default; BSC mainnet (56) additionally
/// requires ALLOW_MAINNET=1 (CC's approval first), and every other
/// chain is refused outright — previously only 56 was gated, so a
/// mistyped --rpc-url pointing at e.g. Ethereum mainnet would have
/// deployed the whole stack there with real funds.
///
/// Local dry run:
///   anvil &
///   AUTHORITY_PK_HASH=0x… forge script script/Deploy.s.sol \
///     --rpc-url http://127.0.0.1:8545 --broadcast --unlocked \
///     --sender 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
contract Deploy is Script {
    /// @notice keccak256 of the PUBLIC test authority key (fixed seed in
    /// tools/gen_e2e_vector.mjs; anyone can sign with it). Pinning this
    /// on mainnet would let anyone mint launch permits, so chain 56
    /// refuses it outright (pass 22) — previously only a comment said
    /// "never the test fixture hash on a real deployment".
    bytes32 internal constant TEST_AUTHORITY_PK_HASH =
        0x487c336e0d565589a64585bb6f9d2edb7698ec52411e1268c1422bd39b8cc3bf;

    /// @notice Canonical BSC mainnet PancakeSwap V2 factory and WBNB
    /// (pass 54). Interface probes alone cannot distinguish the real
    /// contracts from a lookalike answering getPair/symbol/decimals,
    /// and the wiring is immutable: a fat-fingered or substituted
    /// address would seed every graduation pool into a fake pair (or
    /// wrap BNB into a fake WBNB) forever. On chain 56 both deploy
    /// modes therefore require exactly these addresses; testnet and
    /// anvil keep accepting mocks/variants. (No canonical addresses
    /// were recorded in the repo before this pass; these are the
    /// well-known PancakeSwap V2 / WBNB deployments on BSC.)
    address internal constant BSC_PANCAKE_FACTORY = 0xcA143Ce32Fe78f1f7019d7d551a6402fC5350c73;
    address internal constant BSC_WBNB = 0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c;

    struct ExternalFactoryInfo {
        address deployer;
        address platform;
        address lpRecipient;
        address pancakeFactory;
        address wbnb;
        address takeover;
        address distributorDeployer;
        address launchDeployer;
        uint256 virtualBnbReserve;
        uint256 graduationThreshold;
        uint256 tokensForSaleBps;
        uint256 creatorShareBps;
    }

    struct FullStackConfig {
        address platform;
        address pancakeFactory;
        address wbnb;
        address lpRecipient;
        uint256 virtualBnbReserve;
        uint256 graduationThreshold;
        uint256 tokensForSaleBps;
        uint256 creatorShareBps;
    }

    function run()
        external
        returns (
            address helper,
            address verifier,
            address permit,
            address launchpad,
            address tokenFactory,
            address takeover,
            address distributorDeployer,
            address launchDeployer
        )
    {
        bytes32 authorityPkHash = vm.envBytes32("AUTHORITY_PK_HASH");
        require(authorityPkHash != bytes32(0), "AUTHORITY_PK_HASH is zero");
        // Parse ALLOW_MAINNET on every chain (pass 39): previously a
        // malformed value was silently ignored off mainnet, and a
        // leftover ALLOW_MAINNET=1 pointed at Chapel deployed a
        // testnet stack with no warning to an operator who meant
        // mainnet. Same for the public test authority hash.
        bool allowMainnet = _envFlag("ALLOW_MAINNET");
        if (block.chainid == 56) {
            require(allowMainnet, "mainnet blocked: set ALLOW_MAINNET=1 only with CC approval");
            require(
                authorityPkHash != TEST_AUTHORITY_PK_HASH,
                "AUTHORITY_PK_HASH is the public test authority key: anyone could sign mainnet permits"
            );
        } else {
            require(
                block.chainid == 97 || block.chainid == 31_337,
                "unexpected chain: only BSC Chapel (97), anvil (31337), or BSC mainnet (56 + ALLOW_MAINNET=1)"
            );
            if (allowMainnet) {
                console2.log("WARNING: ALLOW_MAINNET=1 but chainId is not 56; deploying to a test chain");
            }
            if (authorityPkHash == TEST_AUTHORITY_PK_HASH) {
                console2.log("WARNING: AUTHORITY_PK_HASH is the public test authority key; anyone can sign permits");
            }
        }
        address externalFactory = vm.envOr("TOKEN_FACTORY", address(0));
        ExternalFactoryInfo memory externalInfo;
        bool fullStack = _envFlag("DEPLOY_FULL_STACK");
        require(!(fullStack && externalFactory != address(0)), "DEPLOY_FULL_STACK and TOKEN_FACTORY are mutually exclusive");
        if (externalFactory != address(0)) {
            // Fail before broadcasting anything if the factory wiring is
            // wrong: consumer registration below is irreversible.
            require(externalFactory.code.length > 0, "TOKEN_FACTORY is not a contract");
            externalInfo = _validateExternalFactory(externalFactory);
        }
        FullStackConfig memory cfg;
        if (fullStack) {
            cfg = _readFullStackConfig();
            if (
                block.chainid != 56
                    && (cfg.virtualBnbReserve != 5 ether || cfg.graduationThreshold != 16 ether
                        || cfg.tokensForSaleBps != 8_500 || cfg.creatorShareBps != 7_000)
            ) {
                console2.log("WARNING: economics differ from CC parameters (5/16 BNB, 8500/7000 bps); testnet only");
            }
        }

        vm.startBroadcast();

        helper = _deployF1600Helper();
        ZKNOX_dilithium65 v = new ZKNOX_dilithium65(helper);
        LaunchPermit p = new LaunchPermit(ISigVerifier(address(v)), authorityPkHash);
        Launchpad lp;
        TokenFactory factory;
        RevenueTakeover rt;
        TaxDistributorDeployer dd;
        LaunchDeployer ld;
        if (fullStack) {
            rt = new RevenueTakeover();
            dd = new TaxDistributorDeployer();
            ld = new LaunchDeployer();
            factory = new TokenFactory(
                cfg.platform,
                cfg.creatorShareBps,
                cfg.virtualBnbReserve,
                cfg.graduationThreshold,
                cfg.tokensForSaleBps,
                cfg.pancakeFactory,
                cfg.wbnb,
                cfg.lpRecipient,
                address(rt),
                address(dd),
                address(ld)
            );
            // One-time irreversible wiring, all by the deployer in this run:
            // takeover resolves tokens through this factory, only the
            // Launchpad may create tokens, only the Launchpad may consume
            // permits on a launcher's behalf.
            rt.setFactory(address(factory));
            lp = new Launchpad(p, ITokenFactory(address(factory)));
            factory.setLaunchpad(address(lp));
            p.setConsumer(address(lp));
        } else if (externalFactory != address(0)) {
            lp = new Launchpad(p, ITokenFactory(externalFactory));
            // Same broadcast run, deployer-only, set-once: after this the
            // Launchpad is the only contract that can consume permits on a
            // launcher's behalf.
            p.setConsumer(address(lp));
        }

        vm.stopBroadcast();

        verifier = address(v);
        permit = address(p);
        launchpad = address(lp);
        tokenFactory = fullStack ? address(factory) : externalFactory;
        // Pass 52: mode b returned zeros for takeover/deployers
        // although the external factory's real values were already
        // validated into externalInfo — automation consuming the
        // tuple pointed governance at the zero address.
        takeover = fullStack ? address(rt) : externalInfo.takeover;
        distributorDeployer = fullStack ? address(dd) : externalInfo.distributorDeployer;
        launchDeployer = fullStack ? address(ld) : externalInfo.launchDeployer;

        // Post-deploy wiring checks (read-only; run against the broadcast
        // simulation locally and the fork state when broadcasting).
        require(v.f1600Helper() == helper, "verifier helper mismatch");
        require(address(p.verifier()) == verifier, "permit verifier mismatch");
        require(p.authorityPkHash() == authorityPkHash, "permit pk hash mismatch");
        _requireWithinEip170(helper, "helper");
        _requireWithinEip170(verifier, "verifier");
        // Kernels have no getters; derived CREATE addresses (see
        // VerifierKernels). Code merely existing at a derived
        // address is not identity (pass 59): if the vendor creation
        // order changed, some other contract could sit at nonce 1/2
        // while the real kernels live elsewhere, and every kernel
        // blacklist in the stack would point at the wrong place.
        // Pin the exact runtime codehashes the vendor publishes for
        // the matrix / fused kernels, same as the pin test in
        // test/TokenFactory.t.sol — fail here rather than deploy
        // with a stale blacklist.
        address matrixKernel = VerifierKernels.kernelAddress(verifier, 1);
        address forwardKernel = VerifierKernels.kernelAddress(verifier, 2);
        require(
            matrixKernel.codehash == MATRIX65_HASH,
            "verifier kernel identity mismatch: CREATE nonce 1 codehash != MATRIX65_HASH"
        );
        require(
            forwardKernel.codehash == FUSED65_HASH,
            "verifier kernel identity mismatch: CREATE nonce 2 codehash != FUSED65_HASH"
        );
        _requireWithinEip170(matrixKernel, "matrixKernel");
        _requireWithinEip170(forwardKernel, "forwardKernel");
        _requireWithinEip170(permit, "permit");
        if (launchpad != address(0)) {
            require(address(lp.permitContract()) == permit, "launchpad permit mismatch");
            require(address(lp.factory()) == tokenFactory, "launchpad factory mismatch");
            require(p.consumer() == launchpad, "permit consumer mismatch");
            _requireWithinEip170(launchpad, "launchpad");
        } else {
            require(p.consumer() == address(0), "consumer unexpectedly set");
        }
        if (fullStack) {
            // Pass 51: platform / LP recipient equal to the F1600
            // helper (or verifier/permit) traps the platform 30% /
            // graduation LP in a contract with no rescue path. The
            // verifier's two kernels (derived CREATE addresses, see
            // VerifierKernels) trap funds the same way. setLaunchpad
            // now refuses all of them too, but it runs inside the
            // broadcast sequence; checking here, where simulation
            // still precedes broadcast, fails with a clearer message.
            require(
                cfg.platform != helper && cfg.platform != verifier && cfg.platform != permit
                    && !VerifierKernels.isKernel(verifier, cfg.platform)
                    && cfg.platform != address(0x71) && !_isChainSystemAddress(cfg.platform)
                    && cfg.lpRecipient != helper && cfg.lpRecipient != verifier && cfg.lpRecipient != permit
                    && !VerifierKernels.isKernel(verifier, cfg.lpRecipient)
                    && cfg.lpRecipient != address(0x71) && !_isChainSystemAddress(cfg.lpRecipient),
                "PLATFORM_ADDRESS/LP_RECIPIENT collides with helper/verifier/permit"
            );
            require(rt.factory() == tokenFactory, "takeover factory mismatch");
            require(factory.launchpad() == launchpad, "factory launchpad mismatch");
            require(factory.platform() == cfg.platform, "factory platform mismatch");
            require(factory.creatorShareBps() == cfg.creatorShareBps, "factory creator share mismatch");
            require(factory.virtualBnbReserve() == cfg.virtualBnbReserve, "factory virtual reserve mismatch");
            require(factory.graduationThreshold() == cfg.graduationThreshold, "factory graduation threshold mismatch");
            require(factory.tokensForSaleBps() == cfg.tokensForSaleBps, "factory tokens-for-sale mismatch");
            require(factory.pancakeFactory() == cfg.pancakeFactory, "factory pancake factory mismatch");
            require(factory.wbnb() == cfg.wbnb, "factory wbnb mismatch");
            require(factory.lpRecipient() == cfg.lpRecipient, "factory lp recipient mismatch");
            require(factory.takeover() == takeover, "factory takeover mismatch");
            require(factory.distributorDeployer() == distributorDeployer, "factory distributor deployer mismatch");
            require(factory.launchDeployer() == launchDeployer, "factory launch deployer mismatch");
            _requireWithinEip170(tokenFactory, "tokenFactory");
            _requireWithinEip170(takeover, "takeover");
            _requireWithinEip170(distributorDeployer, "distributorDeployer");
            _requireWithinEip170(launchDeployer, "launchDeployer");
        } else if (externalFactory != address(0)) {
            // Pass 52: mode b had no platform/LP collision check
            // against the contracts this run deploys. The external
            // factory's platform/lpRecipient are pre-existing
            // addresses and the trio/helper CREATE addresses are
            // predictable, so platform == helper trapped the 30%
            // silently, and platform == permit/verifier/launchpad
            // only reverted at the operator's later setLaunchpad —
            // after this script already burned the permit's
            // one-time consumer. (setLaunchpad now also refuses
            // helper/kernels, but that is still after the burn in
            // mode b.) Simulation precedes broadcast, so checking
            // here still fails closed before anything is sent.
            require(
                externalInfo.platform != helper && externalInfo.platform != verifier
                    && externalInfo.platform != permit && externalInfo.platform != launchpad
                    && !VerifierKernels.isKernel(verifier, externalInfo.platform)
                    && externalInfo.platform != address(0x71)
                    && !_isChainSystemAddress(externalInfo.platform)
                    && externalInfo.lpRecipient != helper && externalInfo.lpRecipient != verifier
                    && externalInfo.lpRecipient != permit && externalInfo.lpRecipient != launchpad
                    && !VerifierKernels.isKernel(verifier, externalInfo.lpRecipient)
                    && externalInfo.lpRecipient != address(0x71)
                    && !_isChainSystemAddress(externalInfo.lpRecipient),
                "TOKEN_FACTORY platform/lpRecipient collides with helper/verifier/permit/launchpad"
            );
        }

        console2.log("chainId        ", block.chainid);
        console2.log("f1600Helper    ", helper, helper.code.length, "bytes");
        console2.log("verifier       ", verifier, verifier.code.length, "bytes");
        console2.log("matrixKernel   ", matrixKernel, matrixKernel.code.length, "bytes");
        console2.log("forwardKernel  ", forwardKernel, forwardKernel.code.length, "bytes");
        console2.log("launchPermit   ", permit, permit.code.length, "bytes");
        if (fullStack) {
            console2.log("revenueTakeover", takeover, takeover.code.length, "bytes");
            console2.log("distributorDeployer", distributorDeployer, distributorDeployer.code.length, "bytes");
            console2.log("launchDeployer ", launchDeployer, launchDeployer.code.length, "bytes");
            console2.log("tokenFactory   ", tokenFactory, tokenFactory.code.length, "bytes");
            console2.log("launchpad      ", launchpad, launchpad.code.length, "bytes");
            console2.log("platform       ", cfg.platform);
            console2.log("creatorShareBps", cfg.creatorShareBps);
            if (cfg.creatorShareBps != 7_000) {
                console2.log("WARNING: creatorShareBps != 7000 (CC's 70/30 decision)");
            }
            console2.log("virtualBnbReserveWei", cfg.virtualBnbReserve);
            console2.log("graduationThresholdWei", cfg.graduationThreshold);
            console2.log("tokensForSaleBps", cfg.tokensForSaleBps);
            console2.log("pancakeFactory ", cfg.pancakeFactory);
            console2.log("wbnb           ", cfg.wbnb);
            console2.log("lpRecipient    ", cfg.lpRecipient);
        } else if (launchpad != address(0)) {
            console2.log("launchpad      ", launchpad, launchpad.code.length, "bytes");
            console2.log("tokenFactory   ", tokenFactory, "(external)");
            console2.log("factoryDeployer", externalInfo.deployer);
            console2.log("platform       ", externalInfo.platform);
            console2.log("lpRecipient    ", externalInfo.lpRecipient);
            console2.log("pancakeFactory ", externalInfo.pancakeFactory);
            console2.log("wbnb           ", externalInfo.wbnb);
            console2.log("takeover       ", externalInfo.takeover);
            console2.log("distributorDeployer", externalInfo.distributorDeployer);
            console2.log("launchDeployer ", externalInfo.launchDeployer);
            console2.log("virtualBnbReserveWei", externalInfo.virtualBnbReserve);
            console2.log("graduationThresholdWei", externalInfo.graduationThreshold);
            console2.log("tokensForSaleBps", externalInfo.tokensForSaleBps);
            console2.log("creatorShareBps", externalInfo.creatorShareBps);
            console2.log("WARNING: factory deployer must still call TOKEN_FACTORY.setLaunchpad(launchpad)");
            console2.log("         before launches can create tokens (script cannot: deployer-only)");
        } else {
            console2.log("launchpad       not deployed (TOKEN_FACTORY/DEPLOY_FULL_STACK unset)");
        }
        console2.log("authorityPkHash", vm.toString(authorityPkHash));
    }

    /// @notice Read and validate full-stack config BEFORE broadcasting:
    /// every wiring step that follows is irreversible, so a bad env value
    /// must fail here, not halfway through the deployment. Ranges mirror
    /// TokenFactory's constructor so the two cannot disagree silently.
    function _readFullStackConfig() internal view returns (FullStackConfig memory cfg) {
        cfg.platform = vm.envAddress("PLATFORM_ADDRESS");
        cfg.pancakeFactory = vm.envAddress("PANCAKE_FACTORY");
        cfg.wbnb = vm.envAddress("WBNB");
        cfg.lpRecipient = vm.envAddress("LP_RECIPIENT");
        cfg.virtualBnbReserve = vm.envUint("VIRTUAL_BNB_RESERVE_WEI");
        cfg.graduationThreshold = vm.envUint("GRADUATION_THRESHOLD_WEI");
        cfg.tokensForSaleBps = vm.envUint("TOKENS_FOR_SALE_BPS");
        cfg.creatorShareBps = vm.envOr("CREATOR_SHARE_BPS", uint256(7_000));
        require(cfg.platform != address(0), "PLATFORM_ADDRESS is zero");
        require(cfg.lpRecipient != address(0), "LP_RECIPIENT is zero");
        require(cfg.pancakeFactory.code.length > 0, "PANCAKE_FACTORY is not a contract");
        require(cfg.wbnb.code.length > 0, "WBNB is not a contract");
        require(cfg.pancakeFactory != cfg.wbnb, "PANCAKE_FACTORY == WBNB");
        if (block.chainid == 56) {
            // CC's decided economics are immutable once deployed; a typo
            // (extra zero) must fail here, not silently ship. Changing
            // them on mainnet needs a new decision, then a code change.
            require(cfg.virtualBnbReserve == 5 ether, "mainnet VIRTUAL_BNB_RESERVE_WEI must be 5 BNB (CC parameters)");
            require(cfg.graduationThreshold == 16 ether, "mainnet GRADUATION_THRESHOLD_WEI must be 16 BNB (CC parameters)");
            require(cfg.tokensForSaleBps == 8_500, "mainnet TOKENS_FOR_SALE_BPS must be 8500 (CC parameters)");
            require(cfg.creatorShareBps == 7_000, "mainnet CREATOR_SHARE_BPS must be 7000 (CC 70/30)");
            // Canonical-address pin (pass 54), before the interface
            // probes: a lookalike answering getPair/symbol/decimals
            // would pass those and take every graduation pool.
            require(
                cfg.pancakeFactory == BSC_PANCAKE_FACTORY,
                "mainnet PANCAKE_FACTORY must be the canonical PancakeSwap V2 factory"
            );
            require(cfg.wbnb == BSC_WBNB, "mainnet WBNB must be the canonical WBNB");
            _probePancakeAndWbnb(cfg.pancakeFactory, cfg.wbnb);
        }
        require(cfg.creatorShareBps <= 10_000, "CREATOR_SHARE_BPS > 10000");
        require(cfg.tokensForSaleBps >= 1 && cfg.tokensForSaleBps <= 9_999, "TOKENS_FOR_SALE_BPS out of 1..9999");
        require(
            cfg.virtualBnbReserve >= 1 && cfg.virtualBnbReserve <= 1_000_000 ether,
            "VIRTUAL_BNB_RESERVE_WEI out of range"
        );
        require(
            cfg.graduationThreshold >= 1 && cfg.graduationThreshold <= 1_000_000 ether,
            "GRADUATION_THRESHOLD_WEI out of range"
        );
    }

    /// @notice Strict 0/1 flag env (pass 22): "true"/"2"/"yes" previously
    /// read as unset, so DEPLOY_FULL_STACK=true silently deployed the
    /// permit trio only. Unset = false; anything but exactly "0"/"1"
    /// reverts before broadcasting.
    function _envFlag(string memory name) internal view returns (bool) {
        if (!vm.envExists(name)) return false;
        string memory value = vm.envString(name);
        bytes32 hashed = keccak256(bytes(value));
        if (hashed == keccak256(bytes("1"))) return true;
        if (hashed == keccak256(bytes("0"))) return false;
        revert(string.concat(name, " must be exactly 0 or 1"));
    }

    /// @notice External-factory probes (pass 31). Mode b previously
    /// checked only that TOKEN_FACTORY was a contract, then burned
    /// the permit's one-time consumer on a fresh Launchpad — even
    /// when the factory's launchpad slot was already wired to a
    /// different Launchpad, in which case createToken reverts
    /// NotLaunchpad forever and the permit can never launch. And
    /// on mainnet mode b bypassed every CC-parameter check mode c
    /// enforces: a factory deployed with wrong economics (or the
    /// wrong platform) wired in silently and immutably. Probe the
    /// TokenFactory getters before broadcasting; a generic
    /// ITokenFactory without them stays usable on testnet/anvil
    /// (with a warning) but is refused on mainnet, where only our
    /// factory with CC's parameters may be wired.
    function _validateExternalFactory(address factory)
        internal
        view
        returns (ExternalFactoryInfo memory info)
    {
        (bool okLaunchpad, address wiredLaunchpad) = _probeAddress(factory, "launchpad()");
        if (okLaunchpad) {
            require(
                wiredLaunchpad == address(0),
                "TOKEN_FACTORY launchpad already set: this Launchpad could never create tokens"
            );
        } else if (block.chainid == 56) {
            revert("mainnet TOKEN_FACTORY does not expose launchpad() (not our TokenFactory?)");
        } else {
            console2.log("WARNING: TOKEN_FACTORY does not expose launchpad(); generic factory, testnet only");
        }
        // Pass 39: probe the rest of the factory's immutable wiring on
        // every chain where readable, and log it in mode b. Pass 31
        // checked economics values only: a genuine factory with an
        // unwired takeover (governance bricked for every token), a
        // wrong distributor deployer (every launch reverts), or an
        // attacker's platform / withdrawable LP recipient wired in
        // silently behind the burned consumer, and the one party who
        // must still call setLaunchpad was never identified.
        bool ok;
        (ok, info.deployer) = _probeAddress(factory, "deployer()");
        if (!ok && block.chainid == 56) revert("mainnet TOKEN_FACTORY does not expose deployer()");
        (ok, info.platform) = _probeAddress(factory, "platform()");
        if (!ok && block.chainid == 56) revert("mainnet TOKEN_FACTORY does not expose platform()");
        (ok, info.lpRecipient) = _probeAddress(factory, "lpRecipient()");
        if (!ok && block.chainid == 56) revert("mainnet TOKEN_FACTORY does not expose lpRecipient()");
        (ok, info.pancakeFactory) = _probeAddress(factory, "pancakeFactory()");
        (ok, info.wbnb) = _probeAddress(factory, "wbnb()");
        (bool okTakeover, address takeoverAddr) = _probeAddress(factory, "takeover()");
        info.takeover = takeoverAddr;
        if (okTakeover) {
            require(
                takeoverAddr != address(0) && takeoverAddr.code.length > 0,
                "TOKEN_FACTORY takeover is zero/not a contract: takeover governance would be bricked"
            );
            (bool okFactory, address takeoverFactory) = _probeAddress(takeoverAddr, "factory()");
            require(
                okFactory && takeoverFactory == factory,
                "TOKEN_FACTORY takeover is not wired back to this factory (call takeover.setFactory first)"
            );
        } else if (block.chainid == 56) {
            revert("mainnet TOKEN_FACTORY does not expose takeover()");
        } else {
            console2.log("WARNING: TOKEN_FACTORY does not expose takeover(); generic factory, testnet only");
        }
        (bool okDeployer, address distributorDeployer) =
            _probeAddress(factory, "distributorDeployer()");
        info.distributorDeployer = distributorDeployer;
        if (okDeployer) {
            require(
                distributorDeployer != address(0) && distributorDeployer.code.length > 0,
                "TOKEN_FACTORY distributorDeployer is zero/not a contract: launches would revert"
            );
        } else if (block.chainid == 56) {
            revert("mainnet TOKEN_FACTORY does not expose distributorDeployer()");
        }
        (bool okLaunchDeployer, address launchDeployerAddr) = _probeAddress(factory, "launchDeployer()");
        info.launchDeployer = launchDeployerAddr;
        if (okLaunchDeployer) {
            require(
                launchDeployerAddr != address(0) && launchDeployerAddr.code.length > 0,
                "TOKEN_FACTORY launchDeployer is zero/not a contract: launches would revert"
            );
        } else if (block.chainid == 56) {
            revert("mainnet TOKEN_FACTORY does not expose launchDeployer()");
        }
        (ok, info.virtualBnbReserve) = _probeUint(factory, "virtualBnbReserve()");
        (ok, info.graduationThreshold) = _probeUint(factory, "graduationThreshold()");
        (ok, info.tokensForSaleBps) = _probeUint(factory, "tokensForSaleBps()");
        (ok, info.creatorShareBps) = _probeUint(factory, "creatorShareBps()");
        if (block.chainid != 56) return info;
        require(
            info.virtualBnbReserve == 5 ether,
            "mainnet TOKEN_FACTORY virtualBnbReserve must be 5 BNB (CC parameters)"
        );
        require(
            info.graduationThreshold == 16 ether,
            "mainnet TOKEN_FACTORY graduationThreshold must be 16 BNB (CC parameters)"
        );
        require(
            info.tokensForSaleBps == 8_500,
            "mainnet TOKEN_FACTORY tokensForSaleBps must be 8500 (CC parameters)"
        );
        require(
            info.creatorShareBps == 7_000,
            "mainnet TOKEN_FACTORY creatorShareBps must be 7000 (CC 70/30)"
        );
        // Pin the identity-bearing config to operator-supplied
        // expectations: a copied factory with correct economics but
        // someone else's platform/LP/deployer must not wire in.
        address expectedPlatform = vm.envAddress("EXPECTED_PLATFORM_ADDRESS");
        address expectedLp = vm.envAddress("EXPECTED_LP_RECIPIENT");
        address expectedDeployer = vm.envAddress("EXPECTED_FACTORY_DEPLOYER");
        require(expectedPlatform != address(0), "EXPECTED_PLATFORM_ADDRESS is zero");
        require(expectedLp != address(0), "EXPECTED_LP_RECIPIENT is zero");
        require(expectedDeployer != address(0), "EXPECTED_FACTORY_DEPLOYER is zero");
        require(
            info.platform == expectedPlatform,
            "mainnet TOKEN_FACTORY platform != EXPECTED_PLATFORM_ADDRESS"
        );
        require(
            info.lpRecipient == expectedLp,
            "mainnet TOKEN_FACTORY lpRecipient != EXPECTED_LP_RECIPIENT"
        );
        require(
            info.deployer == expectedDeployer,
            "mainnet TOKEN_FACTORY deployer != EXPECTED_FACTORY_DEPLOYER (setLaunchpad is deployer-only)"
        );
        // Pass 51: takeover / deployers were interface-probed only.
        // A copied factory with correct economics but a malicious
        // takeover (redirects creator tax without a vote) or
        // deployers returning getter-correct fakes wired in behind
        // the burned consumer. Pin their identities like platform.
        address expectedTakeover = vm.envAddress("EXPECTED_TAKEOVER");
        address expectedDistributorDeployer = vm.envAddress("EXPECTED_DISTRIBUTOR_DEPLOYER");
        address expectedLaunchDeployer = vm.envAddress("EXPECTED_LAUNCH_DEPLOYER");
        require(expectedTakeover != address(0), "EXPECTED_TAKEOVER is zero");
        require(expectedDistributorDeployer != address(0), "EXPECTED_DISTRIBUTOR_DEPLOYER is zero");
        require(expectedLaunchDeployer != address(0), "EXPECTED_LAUNCH_DEPLOYER is zero");
        require(info.takeover == expectedTakeover, "mainnet TOKEN_FACTORY takeover != EXPECTED_TAKEOVER");
        require(
            info.distributorDeployer == expectedDistributorDeployer,
            "mainnet TOKEN_FACTORY distributorDeployer != EXPECTED_DISTRIBUTOR_DEPLOYER"
        );
        require(
            info.launchDeployer == expectedLaunchDeployer,
            "mainnet TOKEN_FACTORY launchDeployer != EXPECTED_LAUNCH_DEPLOYER"
        );
        require(
            info.pancakeFactory != address(0) && info.wbnb != address(0)
                && info.pancakeFactory != info.wbnb,
            "mainnet TOKEN_FACTORY pancakeFactory/wbnb unreadable or equal"
        );
        // Canonical-address pin (pass 54), same as full-stack mode:
        // an external factory wired to a lookalike Pancake/WBNB must
        // not take the permit's one-time consumer on mainnet.
        require(
            info.pancakeFactory == BSC_PANCAKE_FACTORY,
            "mainnet TOKEN_FACTORY pancakeFactory must be the canonical PancakeSwap V2 factory"
        );
        require(info.wbnb == BSC_WBNB, "mainnet TOKEN_FACTORY wbnb must be the canonical WBNB");
        _probePancakeAndWbnb(info.pancakeFactory, info.wbnb);
        // Codehash pin: every check above trusts getter answers, so
        // a lookalike factory returning the expected economics and
        // identities from different bytecode — e.g. a createToken
        // that mints to the attacker — would still receive the
        // permit's one-time consumer. Pin the exact runtime the
        // operator reviewed (EXPECTED_FACTORY_CODEHASH, required on
        // mainnet like the other EXPECTED_* pins; unset or malformed
        // reverts in envBytes32, zero is refused explicitly).
        // Testnet/anvil keep the getter-only path, same as the
        // other EXPECTED_* pins.
        bytes32 expectedCodehash = vm.envBytes32("EXPECTED_FACTORY_CODEHASH");
        require(expectedCodehash != bytes32(0), "EXPECTED_FACTORY_CODEHASH is zero");
        require(
            factory.codehash == expectedCodehash,
            "mainnet TOKEN_FACTORY codehash != EXPECTED_FACTORY_CODEHASH (lookalike factory?)"
        );
        return info;
    }

    function _probeAddress(address target, string memory signature)
        internal
        view
        returns (bool ok, address value)
    {
        (bool success, bytes memory ret) = target.staticcall(abi.encodeWithSignature(signature));
        if (!success || ret.length != 32) return (false, address(0));
        return (true, abi.decode(ret, (address)));
    }

    function _probeUint(address target, string memory signature)
        internal
        view
        returns (bool ok, uint256 value)
    {
        (bool success, bytes memory ret) = target.staticcall(abi.encodeWithSignature(signature));
        if (!success || ret.length != 32) return (false, 0);
        return (true, abi.decode(ret, (uint256)));
    }

    /// @notice Mainnet interface probes (pass 22): both addresses are
    /// contracts even when swapped by typo, and the wiring is immutable,
    /// so verify each answers its own interface before broadcasting.
    /// The pancake factory must answer getPair, WBNB must report
    /// symbol WBNB / 18 decimals. Skipped on testnet/anvil, where mock
    /// or variant contracts are legitimate.
    function _probePancakeAndWbnb(address pancakeFactory, address wbnb) internal view {
        (bool okPair, bytes memory pairRet) = pancakeFactory.staticcall(
            abi.encodeWithSignature("getPair(address,address)", wbnb, address(0xdead))
        );
        require(okPair && pairRet.length == 32, "PANCAKE_FACTORY does not answer getPair (swapped with WBNB?)");
        (bool okSymbol, bytes memory symbolRet) = wbnb.staticcall(abi.encodeWithSignature("symbol()"));
        require(okSymbol, "WBNB does not answer symbol() (swapped with PANCAKE_FACTORY?)");
        require(
            keccak256(bytes(abi.decode(symbolRet, (string)))) == keccak256(bytes("WBNB")),
            "WBNB symbol is not WBNB"
        );
        (bool okDecimals, bytes memory decimalsRet) = wbnb.staticcall(abi.encodeWithSignature("decimals()"));
        require(
            okDecimals && decimalsRet.length == 32 && abi.decode(decimalsRet, (uint256)) == 18,
            "WBNB decimals is not 18"
        );
    }

    /// @dev BSC system contracts (0x1000-0x1008, 0x2000) and the
    /// EVM precompiles (0x01-0x0a): no token rescue path, so they
    /// may not be platform / LP recipient (pass 53; the factory
    /// constructor now refuses them too, this fails earlier with
    /// a clearer message).
    function _isChainSystemAddress(address account) internal pure returns (bool) {
        uint160 a = uint160(account);
        return (a >= 0x01 && a <= 0x0a) || (a >= 0x1000 && a <= 0x1008) || a == 0x2000;
    }

    function _requireWithinEip170(address account, string memory label) internal view {
        require(account.code.length <= 24_576, string.concat(label, " exceeds EIP-170"));
    }

    function _deployF1600Helper() internal returns (address helper) {
        bytes memory hexText = bytes(vm.readFile("vendor-verity/test/f1600_65_v19_init.hex"));
        while (
            hexText.length > 0
                && (hexText[hexText.length - 1] == "\n" || hexText[hexText.length - 1] == "\r")
        ) {
            assembly ("memory-safe") {
                mstore(hexText, sub(mload(hexText), 1))
            }
        }
        bytes memory initCode = vm.parseBytes(string.concat("0x", string(hexText)));
        assembly ("memory-safe") {
            helper := create(0, add(initCode, 32), mload(initCode))
        }
        require(helper != address(0), "F1600 helper deploy failed");
    }
}
