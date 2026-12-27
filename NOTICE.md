# NOTICE — 第三方代码与未审计声明

## 本仓库自有代码
`src/`、`test/`、`script/`、`tools/`、`docs/` 为 pq-bsc 自有代码（MIT，见各文件 SPDX 头）。

## 上游验证器（vendor-verity/，当前未随仓库提交）
- 来源：ZKNoxHQ 的 ETHDILITHIUM / ZKNOX ML-DSA 验证器实现（含 ML-DSA-44/65/87），
  本项目实际引用 `src/ZKNOX_dilithium65.sol`（部署/端到端测试）与
  `src/ZKNOX_mldsa_wire.sol`（wire-key 评估测试），以及其 `lib/forge-std`、
  `lib/InterfaceVerifier` 与 JS 签名依赖（@noble/post-quantum 等）。
- 许可：MIT，Copyright (c) 2025 ZKNoxHQ。公开仓库若以任何形式再分发其代码，
  必须保留该版权与许可声明（上游 `LICENSE` 全文）。
- **未审计**：上游 README 明示 "experimental work, not audited: DO NOT USE IN
  PRODUCTION, LOSS OF FUND WILL OCCUR"。本项目沿用此声明：当前代码仅供技术验证与
  公开开发，**未发币、未部署主网**；主网部署与发币需 CC 批准并另行评估审计。

## 公开仓库的引用方式（待执行，2026-12-27 评估）
- 现状：`vendor-verity/`（约 161M）与 `vendor-ethdilithium/`（约 40M）被
  `.gitignore` 排除，本地提交单独 clone 不能构建。
- 推荐：**git submodule 指向 upstream 仓库并钉住具体 commit**，而不是把 161M
  整树 vendoring 进本仓库。理由：体积小、来源与版本可核查、许可归属清晰、
  上游更新可控；代价是 clone 需 `--recurse-submodules`，README 构建步骤要写明。
- 执行前必须核对：upstream 仓库地址与当前 vendored 副本对应的确切 commit
  （本地副本无 .git 记录时需与上游逐文件比对后才能钉版，不能凭印象填写），
  以及 submodule 内的 forge-std/InterfaceVerifier 嵌套子模块能否递归拉取。
- 备选：只 vendoring 实际引用的少数文件 + 上游 LICENSE。体积可控但容易与上游
  漂移、且需人工维护文件清单，仅在 submodule 路线不可行时采用。
