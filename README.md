# pq-bsc — 真抗量子 Meme 发射台 (开发中)

在 BSC 上用 ML-DSA-65 (FIPS 204, NIST 3 级) 签名授权发币许可，验证合约全开源、可独立验证。
路线：先技术验证 + GitHub 公开开发，再决定是否发币/上线。CC 已定路线 B：纯合约 ML-DSA-65 验证到底，不依赖官方预编译（预编译适配器仅作可选路径）。**当前未发币、未部署主网。**

## 结构
- `src/LaunchPermit.sol` — 一次性发币许可：权威方 ML-DSA-65 签名绑定
  chainId + 合约地址 + launcher + 发射参数哈希 + nonce + 过期时间，防重放/防跨链重放。
  链上只钉住展开公钥 (38,112 B) 的 keccak256，公钥随 calldata 传入。
- `src/Launchpad.sol` — 原子发射原型：单笔校验参数→烧许可→经 `ITokenFactory`
  接口建币，失败整笔回滚不烧 nonce；代币分配/建池规则待 CC 定，未部署。
- `src/ISigVerifier.sol` — ERC-7913 风格验证器接口，与 vendored 验证器一致。
- `src/PrecompileVerifier.sol` — BEP-736 ML-DSA-65 预编译（0x71）适配器，与
  LaunchPermit 直接兼容（FIPS 公钥 1,952 B，calldata ~5.4KB）；Hooke 未激活时
  fail-closed。2026-12-27 已在 Chapel 测试网只读实测验通我们的许可向量
  （`tools/check_precompile_chapel.mjs`），主网 0x71 仍返回空数据、未激活。
- `vendor-verity/` — 上游 ML-DSA-44/65/87 验证器候选实现（未审计，DO NOT USE IN PRODUCTION），
  已跑通 NIST KAT + ACVP 向量；单次验证约 1.15M gas，适合低频许可验证。
- `test/LaunchPermit.t.sol` — 许可逻辑测试（mock 验证器）。
- `test/LaunchPermitE2E.t.sol` — 端到端测试：真验证器 + 真 ML-DSA-65 签名
  （`test/fixtures/e2e_permit.json`，由 `tools/gen_e2e_vector.mjs` 用公开固定
  测试种子生成，**不是真实权威密钥**）跑通 consumePermit 并测 gas。

## 构建
Foundry，`evm_version = cancun`（不依赖 Osaka 新操作码，兼容 BSC）：
`forge test`

## 部署（路线 B，纯合约）
`script/Deploy.s.sol` 依次部署 F1600 helper → ZKNOX_dilithium65 → LaunchPermit，
可选环境变量 `TOKEN_FACTORY`（已部署的 `ITokenFactory` 地址）：设置时同笔运行内
再部署 Launchpad 并 `setConsumer(launchpad)` 完成不可逆接线，未设置时只部署许可
三件套、consumer 保持未设。需环境变量 `AUTHORITY_PK_HASH`（展开公钥的 keccak256）；脚本默认拒绝 BSC 主网
（chainId 56），除非显式 `ALLOW_MAINNET=1`（需 CC 批准）。本地全流程干跑
（anvil 部署 + 真签名消费许可 + 重放拒绝）：`bash tools/anvil_smoke.sh`。
