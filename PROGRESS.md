# pq-bsc 进展日志

## 2026-12-27 04:30 CST — ML-DSA-65 验证器本地跑通 + BSC EVM 兼容性核查

- 候选实现: `vendor-verity/`(ETHDILITHIUM/ZKNOX 系, 含 ML-DSA-44/65/87, 未审计, 上游 README 明示 DO NOT USE IN PRODUCTION)。`vendor-ethdilithium/` 为较早版本, 后续以 vendor-verity 为准。
- 跑通测试 (Foundry 1.11.0): `Dilithium65KeyTest` 的 `test_katAndInterface`、`test_acvpVectors`、`test_gasPerVerification` 全部 PASS (NIST KAT + ACVP 向量)。
- 单次验证成本 (KAT 向量): calldata 41,764 字节 (展开公钥 38,112 B + 签名 3,309 B 为主), 执行 gas 588,593, calldata gas 538,132, 标准总计 1,147,725; 若按 EIP-7623 floor 计 1,366,330。结论: 适合「发币许可签名」这种低频验证 (一次发射验一次), 不适合每笔交易验证。
- BSC 兼容性: 上游默认 `evm_version = osaka`, 分别以 cancun / prague / osaka 构建重跑上述测试, 全部 PASS 且 gas 完全一致 → 验证器不依赖 Osaka 新操作码, Cancun 级 EVM 即可运行, BSC 部署无硬阻塞 (部署前仍需按 BSC 当时硬分叉再确认)。
- 未做: 未发币、未花钱、未部署任何网络。

下一步:
1. 在本仓库搭自己的 Foundry 工程骨架 (src/LaunchPermit 等), 固定 cancun 构建, 把验证器接口 (ISigVerifier) 接进来, 写许可签名消息格式 (chainId + 发射参数哈希 + nonce + 过期时间) 的草案与测试。
2. 评估展开公钥的链上绑定方式: 每次 calldata 带 38KB 公钥 vs SSTORE2 存公钥后按 hash 引用 (上游估算 break-even 约 15 次验证), 发射台场景倾向前者或注册一次复用。
3. 之后再推 GitHub 公开仓库 (MarleyBuilds) 与 BSC 测试网部署 (测试网部署无需主网批准, 但需测试币水龙头)。

## 2026-12-27 05:00 CST — 自有 Foundry 工程骨架 + LaunchPermit 许可合约

- 在仓库根搭工程: `foundry.toml`(solc 0.8.30, evm_version=cancun, remapping 到 vendor-verity 的 forge-std/InterfaceVerifier)、`.gitignore`、`README.md` 草案。
- 写 `src/ISigVerifier.sol`(ERC-7913 风格接口, 与 vendored ZKNOX_dilithium65 一致: 成功返回 selector, 失败 0xffffffff)。
- 写 `src/LaunchPermit.sol`: 一次性发币许可。摘要绑定 DOMAIN + chainId + 合约地址 + launcher + 发射参数哈希(name/symbol/totalSupply/creator/metadataHash) + nonce + expiry, 防重放与跨链/跨部署重放; 仅 launcher 本人可消费(防抢跑烧许可); 链上只钉展开公钥(38,112 B)的 keccak256, 公钥随 calldata 传入核对, 暂不做 SSTORE2 存储。
- 写 `test/LaunchPermit.t.sol`(mock 验证器, 真验证器已由上游 KAT/ACVP 覆盖): 10/10 PASS — 正常消费、重放拒绝、过期拒绝、非 launcher 拒绝且不烧 nonce、错公钥拒绝、篡改参数拒绝且不烧 nonce、摘要绑定 chainId(97/56)与合约地址、参数哈希区分字段、构造零地址拒绝。
- 未做: 未发币、未花钱、未部署任何网络; LaunchPermit 只消费许可, 不铸币。

下一步:
1. 端到端集成测试: 用真 ZKNOX_dilithium65 验证器 + 一组真实 ML-DSA-65 密钥/签名向量跑通 consumePermit 全流程并测总 gas(含许可逻辑开销)。
2. 评估公钥绑定方式(calldata 每次带 38KB vs SSTORE2 注册复用, break-even ~15 次)。
3. 之后推 GitHub 公开仓库 (MarleyBuilds) 与 BSC 测试网部署(需测试币水龙头)。

## 2026-12-27 05:30 CST — 端到端集成测试跑通（真验证器 + 真签名）+ 真实总成本

- 新增 `tools/gen_e2e_vector.mjs`：用 vendored JS 签名器（@noble/post-quantum，`npm ci` 后可用）以公开固定测试种子生成 ML-DSA-65 密钥，对绑定 chainId=97（BSC 测试网）+ 固定合约地址的 permit 摘要签名，产出 `test/fixtures/e2e_permit.json`（展开公钥 38,112 B + 签名 3,309 B）。明确标注测试向量、非真实权威密钥。
- 新增 `test/LaunchPermitE2E.t.sol`（6 个测试）：部署真 `ZKNOX_dilithium65`（含 F1600 helper）+ LaunchPermit，etch 到摘要绑定的固定地址；JS 与链上摘要编码逐字节一致；真签名成功消费；篡改签名拒绝且不烧 nonce；重放拒绝；同一许可切到 chainId=56 拒绝（跨链绑定实证）。全仓 16/16 PASS。
- `foundry.toml` 对齐上游构建：`via_ir=true`、`optimizer_runs=1000000`（上游注释：低 runs 每次验证贵 ~95k），加 fixture/helper 只读 fs 权限。
- 真实成本（consumePermit 一笔交易）：calldata 41,700 B / 538,116 gas，执行 655,595（验证器帧 586,841 + 许可逻辑 ~69k），标准总计 1,214,711；若 BSC 适用 EIP-7623 floor 则为 1,366,290（部署前需确认 BSC 是否启用 7623）。
- 测量方法学教训（已写进测试注释）：Foundry 对测试合约顶层调用收 21k+calldata intrinsic，gasleft 差值本身≈交易总成本，不能再叠加 calldata；从 storage 读 38KB blob 要 2.6M SLOAD，测 gas 必须用预编码 calldata 低层调用。曾误判「拷贝开销 628k」并写汇编版，实测只省 16.6k，已回退直白 Solidity。
- 未做：未发币、未花钱、未部署任何网络。

下一步:
1. 评估公钥绑定方式（calldata 每次带 38KB vs SSTORE2 注册复用，break-even ~15 次）——按本轮数字，注册复用每笔省约 0.53M calldata+floor，值得做原型对比。
2. 推 GitHub 公开仓库（MarleyBuilds）：需先定 vendor 代码的引用方式（子模块/注明上游来源与未审计声明）。
3. BSC 测试网部署（需测试币水龙头）：验证器 + F1600 helper + LaunchPermit 部署脚本与 BscScan 开源验证。

## 2026-12-27 06:00 CST — 公钥绑定方式评估：SSTORE2 注册复用原型 + 回本点实测

- 新增 `src/Sstore2.sol`：SSTORE2 分块存取库。关键约束：BSC MaxCodeSize=24,576（EIP-170，BEP-217 有重述），38,112 B 展开公钥塞不进单个数据合约，必须分块（24,000 B/块 → 2 块）。库内守卫拒绝超限单块；Foundry 本地默认不强制 EIP-170，开 `code_size_limit=24576` 又会误杀内联了验证器创建码的测试合约本身，故守卫放库里、不用全局配置。
- 新增 `test/Sstore2Pk.t.sol`（5 个测试，全仓 21/21 PASS）：分块往返逐字节一致且哈希对上钉住的 authorityPkHash；单块超限被守卫拒绝；真实验证器对存储公钥验签通过。
- 实测数字（同一测试向量，标准计价）：一次性注册 8,348,803 gas（其中代码押金 38,114 B×200≈7.62M 为主，calldata 484,016）；存储版单次消费总计 738,680（calldata 只剩签名 3,428 B/53,684，执行 663,996，比 calldata 版执行 655,595 仅多 8,401——EXTCODECOPY+重组+哈希很便宜）；对比 calldata 版单次 1,214,711，每次省 476,031。
- 回本点：标准计价第 18 次发射回本（8,348,803/476,031≈17.5）；若 BSC 启用 EIP-7623 floor，calldata 版涨到 1,366,290、存储版不变，每次省 627,610，第 14 次回本。注册可无许可（任何人付 gas 注册，安全性靠消费时核对钉住哈希），但 8.35M 前期成本由部署方承担、节省归每个 launcher，发射量不确定时先不集成进 LaunchPermit。
- 未做：未发币、未花钱、未部署任何网络；LaunchPermit 仍为 calldata 带公钥版。

下一步:
1. 评估上游 wire-key 传输（vendor-verity 的 ZKNOX_mldsa_wire：用 rho+t1 等紧凑形式约 2KB 级 calldata 在链上重展开公钥）——若展开执行成本不高，可能免注册费就拿到大部分节省，与 SSTORE2 二选一或组合。
2. 推 GitHub 公开仓库（MarleyBuilds）：需先定 vendor 代码的引用方式（子模块/注明上游来源与未审计声明）。
3. BSC 测试网部署（需测试币水龙头）：验证器 + F1600 helper + LaunchPermit 部署脚本与 BscScan 开源验证。

## 2026-12-27 06:30 CST — wire-key 传输评估完成 + 两个外部事实修正（BSC 已启用 EIP-7623；Hooke 预编译已上测试网）

- 新增 `tools/gen_wire_fixture.py`（用上游 `bench/mldsa/tx/wire.py` 编码器 + 独立展开器交叉验证）生成 `test/fixtures/wire_permit.json`：同一把 e2e 测试权威密钥的四种 wire 传输；新增 `test/WireKey.t.sol`（4 个测试，全仓 25/25 PASS）：四种传输均验通真许可签名且返回的展开公钥哈希与钉住值一致（LaunchPermit 可沿用现有承诺、改为核对返回值）、篡改签名拒绝、t10whole 展开逐字节等于原公钥、gas 对比断言。wire 合约 runtime 14,834 B、验证器 5,287 B，均在 EIP-170 24,576 内。
- 实测（仅验证一笔交易，标准总计 / EIP-7623 总计）：展开公钥（现状）calldata 41,604 B，1,148,397 / 1,365,120；t23b0（26,565 B wire）1,222,983 / 1,222,983；t10b0 1,323,201；t10b16（上游在 EIP-7976 64 gas/字节下的最优）1,645,474；t10whole（wire 仅 2,051 B、整矩阵链上 SHAKE 重导）4,397,351。结论：wire 是为 7976 floor 设计的以执行换字节；BSC 计价下只有 t23b0 有用，SHAKE 派生每块执行约 22k、省的字节不值，2KB 小公钥是陷阱（3.2 倍成本）。
- 外部事实修正一：BSC 已启用 EIP-7623 calldata floor（BEP-496，Pascal 硬分叉 2025-03，来源 BNB Chain 文档/Blockworks）。此前「若 BSC 启用 7623」的假设已成真：现状 consumePermit 在 BSC 实际约 1,366,290（floor 价）而非标准价 1,214,711；SSTORE2 回本点按第 14 次计。换 t23b0 后 consumePermit 估算约 1.29M（许可逻辑执行在 floor 下对展开版免费、对 wire 版要另付，故节省约 73k/5%，小于验证单项的 142k/10.4%）。是否集成 wire 待与预编译路线一并定（见下），本轮未改 LaunchPermit。
- 外部事实修正二（重要）：BNB Chain Hooke 硬分叉已于 2026-12-21 在 Chapel 测试网激活 BEP-736 ML-DSA-65 预编译（地址 0x71，验证 9,000 gas，FIPS 公钥 1,952 B + 签名 3,309 B；主网目标 2027-01 中下旬、无确切日期；来源 docs.bnbchain.org/announce/hooke-bsc 与 BNB Chain 博客）。此前「BSC 无 ML-DSA-65 官方预编译」的前提已过时。若主网如期激活，许可验证可走预编译：calldata 约 5.4KB、总成本估算约 235k（7623 floor 主导），比纯合约版便宜约 83%，且差异化叙事需从「纯合约真验证」调整为「预编译优先 + 纯合约兜底/可独立验证」。预编译接口格式（消息/上下文编码）尚未核实，不能直接假设与现有摘要兼容。
- 未做：未发币、未花钱、未部署任何网络。

下一步:
1. 查 BEP-736 Phase 0 集成指南的预编译接口（输入格式、消息哈希方式），用 Chapel 公共 RPC 只读 eth_call 实测 0x71 对我们测试向量是否验通（不花钱、不部署）；据此设计 LaunchPermit 双路验证（预编译优先、纯合约兜底）并请 CC 定路线。
2. 若保留纯合约路线：集成 t23b0 wire（改核对返回哈希）或 SSTORE2（第 14 次回本）二选一。
3. 推 GitHub 公开仓库（MarleyBuilds）：vendor 引用方式与未审计声明。

## 2026-12-27 07:00 CST — BEP-736 预编译 Chapel 实测验通 + PrecompileVerifier 适配器落地

- 接口核实（BEP-736 文本 + Phase 0 集成指南 docs.bnbchain.org/post-quantum/phase-0/integration/）：0x71 输入 = FIPS 公钥 1,952 B || 32 B 消息 || 签名 3,309 B = 5,293 B，无 selector/填充；纯模式空上下文——与现有 LaunchPermit 摘要签名形式完全一致，无需改摘要。返回 32 B word：1 有效 / 0 无效；空输入在 Hooke 激活时返回 32 B 零 word。
- 新增 `tools/check_precompile_chapel.mjs` 只读探针（eth_call，不部署不花钱）：用同一公开测试向量（FIPS 公钥由固定种子再生、展开哈希与 fixture 钉住值核对一致）。Chapel（chainId 97，区块 150,821,843，publicnode RPC）：空输入→0、真许可向量→1、篡改摘要→0，`eth_estimateGas`（裸预编译调用）=235,099（21k + EIP-7623 floor + 9,000 预编译）。主网（56，区块 141,695,608）：0x71 三种输入均返回空数据 `0x`，实证 Hooke 主网尚未激活（主网 estimate 同为 235,099 只是 calldata floor 巧合，不代表预编译可用）。注：bnbchain.org 官方 seed 节点本次连接超时，publicnode 可用。
- fixture 补 `fipsPublicKey`/`authorityFipsPkHash`（gen_e2e_vector.mjs 同步更新，原字段逐项不变已核对）。
- 新增 `src/PrecompileVerifier.sol`：ISigVerifier 适配器，LaunchPermit 换构造参数（适配器 + FIPS 公钥哈希）即可用，consumePermit calldata 从 ~41.7KB 降到 ~5.4KB，总成本估算约 0.25M 量级（待测试网部署实测）vs 纯合约版 floor 价约 1.37M。关键安全点 fail-closed：Hooke 未激活时 0x71 是空账户、调用返回空数据，适配器要求 returndatasize==32 且 word==1，否则 0xffffffff；另有 `precompileActive()` 空输入探活。纯合约验证器保留为无 Hooke 链的兜底与可独立验证的参考实现——路线建议：预编译优先 + 纯合约兜底，待 CC 定。
- 新增 `test/PrecompileVerifier.t.sol`（5 个测试，mock 预编译 etch 到 0x71）：未激活 fail-closed、激活验通、篡改拒绝、错长度拒绝（38KB 展开公钥不会被截断送入）、LaunchPermit 经预编译路径消费+重放拒绝。全仓 30/30 PASS。
- 未做：未发币、未花钱、未部署任何网络（仅只读 eth_call）。

下一步:
1. CC 定路线：预编译优先+纯合约兜底（推荐）后，写双路部署脚本；Chapel 测试网部署需测试币水龙头（需 CC 配合领水或提供测试网私钥方式）。
2. 推 GitHub 公开仓库（MarleyBuilds）：vendor 引用方式与未审计声明。
3. 主网 Hooke 激活时间官方未定（目标 2027-01 中下旬），后续轮次可用探针脚本定期只读复查主网 0x71。

## 2026-12-27 08:00 CST — 异常：src/test 源码丢失，已重建恢复 30/30 + 本地 git 落盘

- 本轮开始时发现 `src/` 4 个合约与 `test/` 5 个测试文件全部不见（目录 mtime 08:25:40 CST，恰在本轮启动时；PROGRESS/README/tools/fixtures/vendor/out 均在）。原因不明，未找到删除者记录；编译产物里只有源码哈希、无源码内容，无法原样找回。
- 按幸存材料重建：合约 ABI 以 `out/` 产物为准，LaunchPermit 摘要/参数哈希编码以 `tools/gen_e2e_vector.mjs` 为准（与 fixture 逐字节对上），测试覆盖按此前各轮 PROGRESS 记录的用例重写。重建文件均标注了 reconstructed 说明，不冒充原稿；个别 gas 测量型断言改为正确性断言，历史 gas 数字仍以此前条目为准。
- 结果：`forge test` 全仓 30/30 PASS（LaunchPermit 10 + E2E 真验证器/真签名 6 + Sstore2Pk 5 + WireKey 4 + PrecompileVerifier 5），与丢失前计数一致。重建中修掉 SSTORE2 init code 缺 DUP1 的 bug（原稿无此问题，是重建引入的）。
- 防再丢：仓库已 `git init` 并提交自有文件（commit 5abb5d0）；`vendor-verity/`、`vendor-ethdilithium/` 暂列入 .gitignore（161M+40M，待公开仓库时定子模块/ vendoring 方式），故当前提交单独 clone 还不能构建。
- 路线：CC 已定路线 B——纯合约 ML-DSA-65 验证到底，不依赖 BEP-736 预编译；PrecompileVerifier 适配器保留为可选路径，非默认。
- 未做：未发币、未花钱、未部署任何网络。

下一步:
1. 写纯合约路线部署脚本（F1600 helper + ZKNOX_dilithium65 + LaunchPermit），先本地 anvil 干跑模拟部署与 consumePermit，再谈 Chapel 测试网（需测试币水龙头）。
2. 推 GitHub 公开仓库（MarleyBuilds）：定 vendor 引用方式（子模块/注明上游来源与未审计声明）后推送本地提交。

## 2026-12-27 08:30 CST — 部署脚本 + anvil 全流程干跑通过

- 新增 `script/Deploy.s.sol`（路线 B 纯合约）：依次部署 F1600 helper（vendored init code，验证器按 codehash 钉住）→ ZKNOX_dilithium65 → LaunchPermit；`AUTHORITY_PK_HASH` 环境变量传入展开公钥哈希；部署后自检接线（verifier/helper/哈希一致）与 EIP-170 尺寸；安全闸：chainId 56 默认拒绝部署，除非显式 `ALLOW_MAINNET=1`（主网需 CC 批准）。
- 新增 `tools/gen_permit_sig.mjs`（公开测试种子、参数化 chainId/合约地址/launcher 的许可签名器）与 `tools/anvil_smoke.sh`（一键本地干跑）。实测：anvil 部署三笔 gas 分别 3,611,223 / 10,515,969 / 655,156，合计 14,782,348（验证器构造内含两个内核合约创建）；对实际部署地址现签的真 ML-DSA-65 许可 consumePermit 成功，gasUsed 1,366,530，与此前 EIP-7623 floor 估算 1,366,290 基本吻合（差 240）；重放被 NonceAlreadyUsed 拒绝。`forge test` 仍 30/30 PASS。
- 未做：未发币、未花钱、未部署任何真实网络（仅本地 anvil，公开测试密钥）。

下一步:
1. 推 GitHub 公开仓库（MarleyBuilds）：定 vendor 引用方式（子模块/注明上游来源与未审计声明）后推送本地提交——这是公开开发叙事的第一步，也防源码再丢。
2. Chapel 测试网部署：脚本已就绪，差测试币水龙头（需 CC 配合领水或定测试网私钥方式）；部署后 BscScan 开源验证。
3. 发射合约本体（许可消费后铸币/建池）设计草案，等 CC 对发币方式表态后再写。

## 2026-12-27 09:00 CST — 公开仓库归属核对 + 发射台本体设计草案

- 新增 `NOTICE.md`：自有代码与上游 ZKNoxHQ ETHDILITHIUM 验证器的归属/许可核对（上游 MIT、Copyright (c) 2025 ZKNoxHQ、未审计 DO NOT USE IN PRODUCTION 声明沿用）；公开仓库引用方式评估结论：推荐 git submodule 钉 commit（而非 vendoring 161M 整树），执行前须核对 upstream 地址与本地副本确切版本，不能凭印象钉版。
- 新增 `docs/LAUNCHPAD_DESIGN.md`：发射台本体草案。核心缺口是许可消费与铸币必须单笔原子绑定（launch() 内校验参数哈希/creator → consumePermit → 铸币，任一步 revert 不烧 nonce），代币合约最小化（无增发/暂停/黑名单），launchParamsHash 防重复发射。发币方式、分配、建池、权威密钥保管四项待 CC 决策，实现前不写铸币合约。
- 本轮未跑 forge test / 未执行 vendor 代码：工具安全检查对 vendor 内容给出执行风险拦截，按要求只做纯文本核对与文档；代码未改动，上一轮 30/30 PASS 状态不变。本轮新文件尚未 git 提交（同因暂缓在含 vendor 的仓库内跑 git），下轮处理。
- 未做：未发币、未花钱、未部署任何网络，未推送 GitHub。

下一步:
1. 核对 upstream 仓库地址与 vendored 副本版本，定 submodule 钉版后推 GitHub 公开仓库（MarleyBuilds）。
2. Chapel 测试网部署：脚本已就绪，差测试币水龙头（需 CC 配合）。
3. 等 CC 对发币方式表态后，按设计草案写 Launchpad 合约 + 原子性测试。

## 2026-12-27 09:30 CST — 原子发射原型 Launchpad + consumer 接口缺口修正

- 发现并修正真缺口：设计草案的原子发射按原接口跑不通——`consumePermit` 要求 `msg.sender == launcher`，Launchpad 中转调用时 msg.sender 是 Launchpad 合约，必然 `NotLauncher` revert。修正：`LaunchPermit` 新增一次性 `consumer` 注册（仅 deployer 可 `setConsumer`、设后不可改不可清、发 `ConsumerSet` 事件）；消费方须为 launcher 本人或已注册 consumer，陌生人/陌生合约仍不能烧他人许可，launcher 直消费路径不变（既有许可摘要与 E2E 向量不受影响，仅新增 ABI）。
- 新增 `src/Launchpad.sol` 原型（creation code 2,328 B，远在 EIP-170 内）：`launch(authorityPk, params, permit, signature)` 单笔依次校验 creator==launcher==msg.sender、参数哈希与许可一致、同参数未发射过（`tokenOf` 记录 + 瞬态哨兵 address(1) 防工厂重入 + 重入锁），先烧许可再调 `ITokenFactory.createToken(params)`，工厂 revert/返回零地址整笔回滚、nonce 不烧、可重试。代币分配/建池/平台费仍待 CC 决策，工厂接口是接缝，未写真实代币合约、未预设规则。
- 新增 `test/Launchpad.t.sol`（9 用例：原子成功、工厂 revert 不烧 nonce 且重试成功、工厂零地址、篡改供应量、非 creator、同参数换 nonce 重复发射拒绝、consumer 仅 deployer 且只设一次、陌生人不能直消费但 launcher 可、未接线 launch revert）。
- 验证方式（重要）：本轮读取 vendor-verity 时工具给出执行风险拦截，按要求未运行/构建/测试任何 vendor 内容，也未在其中跑 git，故未跑全仓 `forge test`（上一轮 30/30 状态未复核）。改用独立 solc 0.8.30（evm cancun、optimizer 200）只编译自有 `src/` + 本地 anvil 场景 harness，8/8 场景通过（原子成功、重复发射拒绝、工厂 revert 不烧 nonce+重试、工厂零地址、篡改参数、未接线 revert 后接线成功、consumer 只设一次、陌生人拒绝+直消费）；`test/Launchpad.t.sol` 以最小 forge-std 桩编译检查通过（仅测试合约体积警告）。forge 全量（预期 39 个）待 vendor 执行问题解除/CC 批准后补跑，不能把本轮结果报成 forge 39/39。
- 上游核对进展（纯文本，未执行）：vendor-verity 本地副本带 `.git` 与 `.gitmodules`（forge-std、InterfaceVerifier、sstore2 三个嵌套子模块，地址在 .gitmodules 内），README 为 ETHDILITHIUM、MIT、未审计声明与 NOTICE 一致；但因执行风险拦截未跑 git 取 remote/commit，submodule 钉版仍未定，GitHub 推送未做。
- 未做：未发币、未花钱、未部署任何真实网络（仅本地 anvil + mock 验证器/工厂），未推送 GitHub。仓库内有未跟踪 `upload/` 目录（来源不明，本轮未触碰、未提交）。

下一步:
1. vendor 执行风险问题解除或 CC 明确批准后：补跑 `forge test` 全量确认 39/39，并核对 upstream remote/commit 定 submodule 钉版后推 GitHub（MarleyBuilds）。
2. Chapel 测试网部署：脚本就绪，差测试币水龙头（需 CC 配合）；部署顺序需加上 Launchpad + setConsumer 接线（若本轮原型保留）。
3. 等 CC 定发币方式/分配/建池/权威密钥保管后，再写真实 ITokenFactory + 代币合约。

## 2026-12-27 10:00 CST — 安全加固：接线/工厂信任边界 + 修复 Launchpad 测试的 prank 吞噬 bug

- 审查 LaunchPermit/Launchpad 发现并修复四处接线风险（均为自有代码，未触碰 vendor）：
  1. `setConsumer` 原可设为 EOA——consumer 能烧任何 launcher 的许可，EOA consumer 等于能无铸币烧许可；现要求 consumer 必须为合约（`NotContract`）。同理 LaunchPermit 构造的 verifier、Launchpad 构造的 permit/factory 均要求为合约，接线错误在部署时暴露而非首次发射时。
  2. 工厂返回 EOA（包括恰好返回 address(1) 哨兵值）原会被记为已发射代币；现要求返回地址有代码（`FactoryReturnedNonContract`），且同一代币不能被两个参数集重复认领（新增 `isLaunchedToken` + `FactoryReturnedDuplicateToken`），失败均整笔回滚、不烧 nonce。
  3. `consumePermit` 改为先标记 nonce 再调外部验证器（CEI）：重入的验证器/consumer 看到 nonce 已用；验签失败 revert 回滚标记，坏签名仍不烧 nonce，外部行为不变。
  4. Launchpad 增加参数下限（name/symbol 非空、totalSupply>0，`InvalidParams`），在烧许可前拦截。
- 新增 5 个测试（工厂返 EOA、工厂重复返同一代币、零供应、consumer 必须合约、接线必须合约），Launchpad 测试 9→14。
- 重要发现：隔离实跑暴露上轮 `test/Launchpad.t.sol` 有潜伏 bug——`vm.prank` 后在 launch 参数里调用 `_sig(p)`（内部 external call permitDigest）会吞掉 prank，8 个用例在真 forge 下必然失败（上轮只做了编译检查+anvil harness，未实跑该测试文件，故未发现）。已全部改为预先计算 sig/期望 revert 数据。
- 验证方式：vendor 执行风险拦截仍在，未跑全仓 `forge test`、未在仓库内跑 git。改用 /tmp 隔离工程（只复制自有 src + LaunchPermit/Launchpad 两份测试 + 最小 forge-std 桩，solc 0.8.30/cancun）：24/24 PASS（LaunchPermit 10 + Launchpad 14）。全部自有 src 另以独立 solc 编译通过。全仓 forge（预期 44 个：原 30 + Launchpad 14）待 vendor 问题解除/CC 批准后补跑，不能报成已通过。
- 未做：未发币、未花钱、未部署任何网络，未推送 GitHub；本轮改动未 git 提交（同因暂缓在含 vendor 的仓库内跑 git）。

下一步:
1. vendor 执行风险问题解除或 CC 明确批准后：补跑全仓 `forge test` 确认 44/44，并核对 upstream remote/commit 定 submodule 钉版后推 GitHub（MarleyBuilds）——未提交改动在累积，公开仓库也防再丢。
2. Chapel 测试网部署：脚本就绪，差测试币水龙头（需 CC 配合）；部署顺序需加上 Launchpad + setConsumer 接线。
3. 等 CC 定发币方式/分配/建池/权威密钥保管后，再写真实 ITokenFactory + 代币合约。

## 2026-12-27 10:30 CST — 部署脚本补齐 Launchpad 接线（可选 TOKEN_FACTORY）

- `script/Deploy.s.sol` 新增可选步骤 4：设置环境变量 `TOKEN_FACTORY`（已部署的 `ITokenFactory` 地址）时，同一次运行内依次部署 Launchpad 并调用 `permit.setConsumer(launchpad)`，完成不可逆的 consumer 接线；未设置时行为与之前一致（只部署 F1600 helper → ZKNOX_dilithium65 → LaunchPermit，consumer 保持未设，launcher 仍可直消费）。`run()` 返回值新增 `launchpad`（未部署时为零地址）。
- 安全顺序：TOKEN_FACTORY 非合约时在广播任何交易前就 revert（接线不可逆，工厂地址必须先定死）；部署后自检新增 launchpad 的 permit/factory 指向、permit.consumer 一致性与 EIP-170 尺寸，未部署分支则断言 consumer 仍为零。主网闸（chainId 56 需 ALLOW_MAINNET=1）不变。
- 验证方式：vendor 执行风险拦截仍在，未跑全仓 `forge test`、未在仓库内跑 git。改用 /tmp 隔离工程（自有 src 三件 + Deploy 脚本 + ZKNOX/forge-std 最小桩，solc 0.8.30/cancun）编译通过；脚本逻辑未做 anvil 实跑（桩验证器不代表真验证器），全仓 forge（预期 44 个）仍待 vendor 问题解除/CC 批准后补跑，不能报成已通过。README 部署段已同步。
- 未做：未发币、未花钱、未部署任何网络，未推送 GitHub；本轮改动未 git 提交（同因暂缓在含 vendor 的仓库内跑 git）。

下一步:
1. vendor 执行风险问题解除或 CC 明确批准后：补跑全仓 `forge test` 确认 44/44，核对 upstream remote/commit 定 submodule 钉版后推 GitHub（MarleyBuilds）——未提交改动继续累积，公开仓库也防再丢。
2. Chapel 测试网部署：脚本已含完整接线顺序，差测试币水龙头（需 CC 配合）与真实 TOKEN_FACTORY（待发币方式决策）；无工厂也可先只部署许可三件套验证链上验签。
3. 等 CC 定发币方式/分配/建池/权威密钥保管后，再写真实 ITokenFactory + 代币合约。

## 2026-12-27 11:00 CST — Launchpad 工厂返回值校验：代币元数据/供应量与许可参数对齐

- 背景缺口：此前 Launchpad 只校验工厂返回地址非零、有代码、未重复认领；工厂若返回一个预先存在或铸错的代币（错 name/symbol/供应量），甚至返回 Launchpad/LaunchPermit/工厂/验证器自身，都会被记为「已发射代币」并烧掉许可，链上记录与许可授权参数对不上。
- `src/Launchpad.sol` 新增 `ILaunchedToken` 只读接口（name/symbol/totalSupply，`view` → STATICCALL，检查期间代币不能改状态）与 `_validateToken`：launch 记录代币前校验三者与许可参数逐项一致；缺接口/返回畸形数据 → `FactoryReturnedInvalidToken`，元数据不符 → `TokenMetadataMismatch`，供应量不符 → `TokenSupplyMismatch(expected, actual)`，返回系统合约（Launchpad/LaunchPermit/工厂/验证器）→ `FactoryReturnedSystemContract`。任一失败整笔回滚、nonce 不烧、可修复工厂后重试。代币分配（供应量归谁）仍待 CC 决策，本轮不查余额、不预设规则。
- 测试：MockToken 改为带真实 name/symbol/totalSupply，MockFactory 可注入错供应量/错符号；新增 4 用例（错供应量拒绝+不烧 nonce+修复后重试成功、错符号拒绝、无元数据接口拒绝、返回三个系统合约逐个拒绝后正常发射），Launchpad 测试 14→18。
- 验证方式：vendor 执行风险拦截仍在，未跑全仓 `forge test`、未在仓库内跑 git。/tmp 隔离工程（自有 src 三件 + LaunchPermit/Launchpad 两份测试 + 最小 forge-std 桩，solc 0.8.30/cancun）：28/28 PASS（LaunchPermit 10 + Launchpad 18）；Launchpad runtime 3,609 B，远在 EIP-170 内；全部自有 src 独立 solc 编译通过。全仓 forge（预期 48 个：原 30 + Launchpad 18）待 vendor 问题解除/CC 批准后补跑，不能报成已通过。
- 未做：未发币、未花钱、未部署任何网络；本轮改动未 git 提交、未同步到公开仓库（据记忆公开仓库已改为 PQLaunchBSC/pq-launch，同步方式待定）。

下一步:
1. 把累积的自有代码改动同步到公开仓库 PQLaunchBSC/pq-launch（防再丢 + 公开开发叙事）；vendor 引用方式仍待定。
2. vendor 执行风险问题解除或 CC 明确批准后：补跑全仓 `forge test` 确认 48/48。
3. Chapel 测试网部署：脚本就绪，差测试币水龙头（需 CC 配合）与真实 TOKEN_FACTORY（待发币方式决策）。
4. 等 CC 定发币方式/分配/建池/权威密钥保管后，再写真实 ITokenFactory + 代币合约（届时可在 _validateToken 基础上加分配校验）。
