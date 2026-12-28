# P2 Quantum Agility：离线轮换审批

`agility-policy.js` 是 Node ESM 客户端授权层。调用方提供可信的公开策略和账户快照，
SDK 生成到期计划、核验独立审批、输出 [V2 SDK](V2.md) 参数。它不访问 RPC、钱包或文件，
不持有私钥，不创建后台任务，不签发或发送交易。

这不是链上阈值多签，也不是把多个签名合成为一个。V2 不读取本策略、Passkey、
ML-DSA 或证据摘要。能直接使用原签名密钥的人仍可直接调用 V2。要让本地审批真正约束签名，
须在受信任的签名端实施此检查，保护策略、计数器和签名入口，并让审批人各自核对计划。

## 1. 固定本地策略

以下示例的公钥、已验证注册记录、时间和账户数据均由调用方提供。不要从审批包中取信任根。
`programId`、`vault`、`operator`、`recovery` 是 web3.js `PublicKey`；`genesisHash`
为完整 32 字节的非零 base58，`vault` 始终是原 PDA。所有 slot、版本、nonce、延迟用 `bigint`。

```js
import { createHash } from "node:crypto";
import * as v2 from "./v2.js";
import { createAgilityPolicy, APPROVAL_CONTEXT } from "./agility-policy.js";

const evidenceSha256 = createHash("sha256").update(evidenceBytes).digest("hex");
const trusted = {
  programId, genesisHash, vault, keyVersion: 2n, nonce: 41n,
  expectedConfig: {
    suite: v2.SMALL, publicKey: activePQ, hybrid: false, edPk: Buffer.alloc(32),
    operator, recovery, recoveryPQ, recoverySuite: v2.SMALL, delaySlots: 150n,
  },
  next: { suite: v2.FAST, publicKey: nextPQ, operator: nextOperator, edPk: Buffer.alloc(32) },
  dueAtSlot: 90_000n, lifetimeSlots: 600n, evidenceSha256,
  threshold: 2, minPasskeys: 1,
  approvers: [
    { id: "ops", algorithm: "Ed25519", publicKey: opsSpki },
    { id: "audit", algorithm: "ML-DSA-65", publicKey: auditMlPublic },
    {
      id: "owner", algorithm: "ES256", publicKey: enrolledSpki,
      origin: "https://vault.example.test", rpId: "vault.example.test",
      credentialId, userHandle, backupEligible, signCount, allowZeroCounter: false,
    },
  ],
};
const gate = createAgilityPolicy(trusted);
const plan = gate.plan({ slot: 90_001n, vault, info });
```

- `expectedConfig` 是当前 V2 公共配置，当前主/恢复参数集省略时为 `SMALL`。`next`
  必须显式写出目标参数集，只允许示例中的四个字段。两组均用 `configBytesV2` 校验。
  主、恢复和目标 PQ 公钥为不同的非零 32 字节值。调用方须独立确认新密钥归属、
  参数集和可用性；公钥长度不能证明持有私钥。混合模式的 `edPk` 是 32 字节公钥。
- `info` 为在指定 `vault` 取得的账户快照，含 `owner: PublicKey`、`executable: false`、
  `data: Buffer`。使用 `decodeConfiguredVaultV2` 核验 owner、V2 布局、genesis 和当前配置，
  版本零时还重算 PDA；版本、nonce 必须吻合，拒绝待恢复状态与 slot 回退。
  这是离线输入校验，不验证区块最终性、快照来源、程序字节码、IDL 或现有 session。
  提供独立可信、足够新的 slot 和快照；nonce 变化后重建策略并重新审批。
- 每次有快照时调用 `plan`。未到期返回 `null`；到期自动按参数集是否改变选用
  `rotationPayloadV2`（用途 1，96 字节）或 `migrationPayloadV2`（用途 4，97 字节）。
  有效期为 `[issuedAtSlot, issuedAtSlot + lifetimeSlots)`，长度 1–1,200 slots。
  有效期内复用同一张 `ticket`；过期后再调用会换票，旧审批不再适用。
- `evidenceSha256` 可省略；已有摘要时直接传 **64 位小写十六进制**，不要再次哈希。
  各方应独立核验同一份原始证据字节。摘要绑定所有本地审批，不改变 V2 消息或 payload。
  它证明各方审批了同一摘要，不证明证据内容属实。

## 2. 分开复核与签署

协调端只需传递可 JSON 序列化的 `plan.ticket`（`policySha256`、十进制 `issuedAtSlot`、
32 字节随机 `salt` 的 hex）。其他审批人用自己的可信配置和快照复核，不能用 `review`
把外部票据设为本机的活动票据。不要直接签署别人发来的不透明摘要。

```js
const local = createAgilityPolicy(independentlyPinnedPolicy);
const reviewed = local.review(localSnapshot, receivedTicket);
// 核对 genesisHash、programId、vault、keyVersion、nonce、expiresAtSlot、
// purpose、suite、nextSuite、payloadHex、messageHex 和 evidenceSha256 后：
const opsBytes = reviewed.challenge("ops");
const auditBytes = reviewed.challenge("audit");
const requestJSON = reviewed.passkeyOptions("owner");
```

`policySha256` 是带版本域的固定顺序 JSON 元组的 SHA-256，含链上下文、当前与目标
`configBytesV2`、时间策略、证据摘要、阈值、按序审批人 ID/算法/公钥指纹及 Passkey 注册字段。
审批人的 `challenge(id)` 是以下 UTF-8 JSON 的 SHA-256，返回全新 32 字节 Buffer：

```js
JSON.stringify([APPROVAL_CONTEXT, ticket.policySha256, ticket.salt, ticket.issuedAtSlot,
  reviewed.messageHex, id])
```

`messageHex` 是 `callMessageV2` 原始 32 字节的 hex。审批人 ID 区分大小写，限 1–64 位
字母、数字、`_` 和 `-`。2–64 人，`2 <= threshold <= 人数`；若有 Passkey，
默认要求至少一个，可显式设置 `minPasskeys`（0 到阈值，不超过已注册数量）。
重复 ID、公钥、凭据 ID、同一 RP 的相同用户句柄均拒绝。密钥和人是否真的独立须在登记时核实。

- Ed25519：规范 DER SPKI 公钥；单独审批端用 Node `crypto.sign(null, opsBytes, opsKey)`
  语义，提交 `{ id: "ops", signature }`，签名为 64 字节。
- ML-DSA-65：`@noble/post-quantum/ml-dsa.js` 的 `ml_dsa65`，公钥为 1,952 字节原始值，
  签名为 3,309 字节。独立审批端使用
  `ml_dsa65.sign(auditBytes, auditKey, { context: Buffer.from(APPROVAL_CONTEXT) })`，
  提交 `{ id: "audit", signature }`。这是本地签名域，不兼容发布签名或链上验签。
  两种 `signature` 均传 `Uint8Array` 或 `Buffer`，不是 hex 文本或签名人的私钥。

### Passkey：浏览器端 `get`，Node 端验签

在已固定的 HTTPS 源中，经用户操作调用现代浏览器的 WebAuthn API：

```js
const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(requestJSON);
const credential = await navigator.credentials.get({ publicKey });
const ownerApproval = { id: "owner", assertion: credential.toJSON() };
```

仅支持预先可信登记的 ES256（COSE `-7`，P-256，SHA-256，DER ECDSA 签名），不做注册、
attestation 或账号找回。须在登记端独立验证注册结果和用户归属，保存规范未压缩 DER SPKI
公钥、无填充 base64url 的 `credentialId` 和 `userHandle`、BE 标志及计数基线。
不支持 RSA、EdDSA Passkey、扩展、AppID、跨源 iframe、IP、localhost 或父域 RP。

验证要求 `id === rawId === credentialId`、如返回 userHandle 则精确匹配、
`webauthn.get`、原样 challenge、精确规范 HTTPS origin（含非默认端口，末尾无 `/`），
RP ID 与主机名完全一致，`crossOrigin` 缺省或为 `false`，无 `topOrigin`、`tokenBinding`。
`clientDataJSON` 限 8 KiB，严格 UTF-8，需能按 `JSON.stringify(JSON.parse(text))` 原样往返；
含额外空白、非规范转义或重复字段的客户端会被拒绝。只接受 37 字节 authenticatorData，
校验 `SHA256(rpId)`、UP、UV、保留位、BE/BS 一致性和大端计数，再由 Node `crypto.verify`
验证 `authenticatorData || SHA256(原始 clientDataJSON)`。UV 表示设备已验证用户，不指定验证方式。

默认计数须严格增长；对不支持计数的同步凭据，仅显式 `allowZeroCounter: true` 时允许
`0 → 0`，无法借此检测凭据复制。非零基线绝不接受回退。传给浏览器的是 JSON 请求选项；
校验依据是本机固定策略和重算的 challenge，而非浏览器传回的策略或公钥。

## 3. 一次性放行，接入现有 V2

```js
const approved = gate.authorize(freshSnapshot, [ownerApproval, auditApproval]);
// 先原子核对并更新 approved.counterUpdates 和本次授权记录，再交给独立签名端。
const message = v2.callMessageV2(approved.callParams);
if (!message.equals(approved.message)) throw Error("message mismatch");
// signature 由独立签名端对 message 用当前 SLH-DSA 参数集生成。
if (!v2.verifyCallV2(trusted.expectedConfig.publicKey, message, signature, approved.callParams.suite)) {
  throw Error("wrong current V2 signature");
}
const unsigned = v2.planCallV2({ ...approved.planParams, signature });
```

`authorize` 仅接受当前实例签发且未过期的票据对应的审批，再校验快照、重算消息；
每一份审批都必须有效，含额外提交的票。成功才消耗实例并返回 `approverIds`、`ticket`、
`counterUpdates`、`evidenceSha256`、`callParams`、`message`、`planParams` 和 `nextConfig`。
失败不返回部分结果。`counterUpdates` 含 `{ credentialId, previous, signCount, backedUp }`。
应用须以 `previous` 为比较条件，和 `(genesisHash, programId, vault, keyVersion, nonce)`
的一次性授权记录一起原子提交；冲突则丢弃结果并重新核对。SDK 不提供跨进程锁或持久化，
重启需换票重审。审批和设备计数都是本地状态，不会因链上执行失败自动回滚。

链上仅有 SLH-DSA-SHA2-128s/128f 两种参数集，同属 FIPS 205。始终由**当前**参数集和
当前 operator 授权，混合模式另需当前 Ed25519 签名（若与 operator 相同无需重复）。
`planCallV2` 只生成未签交易指令组，不会提交；不要用会重新读取状态并签名广播的
`sendCallV2` 替换上述消息核对。轮换不改变原 PDA、恢复配置或混合要求。
`nextConfig` 只是预期值，须独立确认链上更新后再固定新配置、版本和 nonce。

## 离线验证

仓库根目录执行 `node --test js/agility-policy.test.js js/agility.test.js js/v2.test.js`。
测试使用临时密钥、内存 V2 账户与自行签名的 WebAuthn assertion fixture，覆盖消息、指令、
证据摘要、计数和时间边界。不代表真机、浏览器、验证器或部署环境通过。
