# 发射台本体设计草案（2026-12-27，待 CC 对发币方式表态后实现）

状态：草案。未写铸币合约、未发币、未部署任何网络。路线 B（CC 已定）：
纯合约 ML-DSA-65 验证到底，不依赖 BEP-736 预编译。

## 已有积木
- `LaunchPermit.consumePermit(authorityPk, permit, signature)`：一次性许可，
  摘要绑定 DOMAIN + chainId + 合约地址 + launcher + launchParamsHash +
  nonce + expiry；仅 launcher 本人可消费；失败不烧 nonce。
  `launchParamsHash = hashLaunchParams(name, symbol, totalSupply, creator, metadataHash)`。
- 实测成本：consumePermit 一笔约 1.37M gas（EIP-7623 floor 主导），
  适合「一次发射验一次」，不适合每笔交易验证。

## 缺口：许可消费与铸币必须原子绑定
现状 `consumePermit` 只烧许可、不铸币，且是 external 独立调用。若发射台
另行铸币，会出现「许可已烧但铸币失败/被抢跑改参数」的窗口。设计要求：

1. **单笔原子交易**：`Launchpad.launch(authorityPk, params, permit, signature)`
   在同一笔交易内依次：校验 `hashLaunchParams(params) == permit.launchParamsHash`
   且 `params.creator == permit.launcher == msg.sender` → 调
   `LaunchPermit.consumePermit(...)` → 部署代币并铸造 `params.totalSupply`
   给 creator（或按后续定的分配规则）。任一步 revert 整笔回滚，nonce 不烧。
2. **参数不可替换**：name/symbol/totalSupply/creator/metadataHash 全部进
   许可哈希，launcher 无法在拿到签名后改供应量或收款人。
3. **代币合约最小化**：标准 BEP-20/ERC-20，无 owner 增发、无暂停、无黑名单，
   构造时一次性铸满；是否 renounce/锁流动性属于发币方式决策，待 CC 定，
   不在本草案预设。
4. **防重复发射**：除 nonce 防重放外，Launchpad 记录
   `launchParamsHash -> token`，同一参数集只能发射一次（防同一许可参数
   换 nonce 重复发同名币；是否允许同名不同参数由产品规则定，链上以哈希为准）。
5. **事件**：`Launched(token, creator, launchParamsHash, nonce)`，与
   `PermitConsumed` 对齐，方便索引与公开核查「每个币都有一张 ML-DSA 许可」。

## 待 CC 决策（实现前）
- 发币方式：许可制（平台签发）还是任何人付费自助发射（许可由谁签）？
- 代币分配：全给 creator / 预留流动性池 / 平台费抽成？
- 是否建池（PancakeSwap）与锁仓期限；metadataHash 指向的元数据托管方式。
- 权威密钥保管：ML-DSA-65 私钥的生成与存储（当前只有公开测试种子，
  真实权威密钥尚未生成，更未上链钉哈希）。

## 安全备注
- 验证器为上游未审计实现（见 NOTICE.md）；主网前需审计或至少独立复核
  KAT/ACVP 覆盖与 F1600 helper codehash 钉住逻辑。
- LaunchPermit 的 authorityPkHash 一经部署不可变；换权威密钥 = 重新部署，
  旧许可因绑定合约地址自动失效，这是预期行为。
