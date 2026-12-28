# Sust `certificate.json` 离线认证

`release-signatures.js` 是独立的 Node.js ESM 模块，使用现有 `@noble/post-quantum`
的 ML-DSA-65 和 SLH-DSA-SHA2-128s。无网络、文件或信任库操作，不改动
`release.py`、通用离线审批、链上调用签名或交易签名。使用 Node.js 20.19+ 和
已安装的 `js` 依赖，在仓库根目录运行：

```sh
node --test js/release-signatures.test.js
```

1. 按 [发布流程](../tools/release/README.md) 生成、复现和审阅构建。签署
   `certificate.json` 的**完整原始字节**，包括末尾换行。不要解析再序列化。
2. 只分发分离签名 JSON，放在发布目录**外**，例如 `bundle.sig.json` 与
   `bundle/` 同级。`release.py verify` 拒绝目录内多余文件。首次信任的公钥策略
   必须通过独立可信渠道固定，不能取自待验签名或随包提供的任意策略。
3. 接收方以本地策略验签，并对同一个不变的目录运行 `release.py verify`，
   V2 传入独立确认的 `--genesis-hash`。两项都必须成功。签名认证证书字节，
   不解析其语义、不读取 `program.so`，也不代替复现构建、部署授权或版本新鲜度检查。

## 签署与验签

以下示例可在仓库根目录用 `node --input-type=module` 从标准输入执行。
将 `bundle` 换成实际目录。示例用临时密钥；正式签署时使用预先配置的专用离线密钥，
不要每次签署都重新生成信任根。只导出 `policy` 和 `signed`，不要序列化或记录
`secretKeys` 或整个密钥生成返回值。

```js
import { readFileSync } from "node:fs";
import {
  ML, SLH, BOTH, generateReleaseKeys, signCertificate, verifyCertificate,
} from "./js/release-signatures.js";

const bytes = readFileSync("bundle/certificate.json");
const { policy, secretKeys } = generateReleaseKeys(1, BOTH); // 或 ML、SLH
try {
  const signed = signCertificate(policy, secretKeys, bytes);
  if (!verifyCertificate(policy, bytes, signed)) throw new Error("签名未通过");
  console.log(JSON.stringify(signed));
} finally {
  for (const key of Object.values(secretKeys)) key.fill(0);
}
```

接收方只需要固定的公开策略、分离签名和证书，无需私钥：

```js
import { readFileSync } from "node:fs";
import { verifyCertificate } from "./js/release-signatures.js";

const json = path => JSON.parse(readFileSync(path, "utf8"));
const trusted = json("trusted/active-policy.json");
const bytes = readFileSync("bundle/certificate.json");
if (!verifyCertificate(trusted, bytes, json("bundle.sig.json"))) {
  throw new Error("拒绝发布");
}
```

`policy` 只有 `{version, suite, publicKeys}`，`signed` 只有
`{version, suite, signatures}`。`version` 是正安全整数策略代次，与证书格式
`sust-build-v1` 及调用域 V1/V2 无关。`suite` 精确匹配以下常量：

- `ML` = `ml-dsa-65`：只含 `ml`。
- `SLH` = `slh-dsa-sha2-128s`：只含 `slh`。
- `BOTH` = `ml-dsa-65+slh-dsa-sha2-128s`：必须同时含 `ml` 和 `slh`，两项都通过。

`publicKeys`、`signatures` 和 `secretKeys` 以这些名称为字段。公钥、签名是
固定长度小写十六进制；私钥是 noble 原始 `Uint8Array`。证书接受非空
`Buffer` 或 `Uint8Array`。签名函数错误时抛异常，验签函数失败返回 `false`。
未知套件、缺项、多项、版本不匹配均拒绝，不探测备用策略。

## 显式升级

只接受 `current.version + 1`。旧策略授权和新策略持有证明可以在不同离线机器
分别产生；双方都核对完全相同的当前策略和候选策略。以下用内存密钥演示：

```js
import {
  ML, BOTH, generateReleaseKeys, authorizeUpgrade, proveUpgrade, verifyUpgrade,
} from "./js/release-signatures.js";

const old = generateReleaseKeys(1, ML);
const next = generateReleaseKeys(2, BOTH);
try {
  const authorization = authorizeUpgrade(old.policy, next.policy, old.secretKeys);
  const proof = proveUpgrade(old.policy, next.policy, next.secretKeys);
  if (!verifyUpgrade(old.policy, next.policy, { authorization, proof })) {
    throw new Error("拒绝升级");
  }
  // 经本地审批后，原子替换受保护的当前策略为刚验证的 next.policy。
} finally {
  for (const keys of [old.secretKeys, next.secretKeys]) {
    for (const key of Object.values(keys)) key.fill(0);
  }
}
```

验证不自动启用新策略。接收端从受保护的本地存储读取当前策略，独立审批目标套件
和公钥；仅当当前策略仍未改变时保存已核验的候选策略，并保护存储免遭回滚。
换钥、换套件或退出双签都要求显式升级；旧策略为双签时授权仍须双签。
不得因验签失败回退旧策略。跨多代时逐代验证。策略代次不区分同一策略签发的多个发布。

## 互操作格式

使用 noble 的纯签名 API `sign(message, key, {context})` 与
`verify(signature, message, publicKey, {context})`，不预哈希。所有字符串均为
UTF-8。策略元组 `P` 为 `[version, suite, ...公钥十六进制字符串]`，双签固定
`ml` 在前、`slh` 在后；`JSON.stringify` 不加空白。

- 证书：context 为 `sust-release-v1/certificate.json`，消息为
  `JSON.stringify(P)`、一个 LF 字节、全部证书字节顺序拼接。
- 升级：消息为 `JSON.stringify([P旧, P新])`。旧授权 context 为
  `sust-release-v1/authorize-upgrade`，新持有证明为 `sust-release-v1/prove-possession`。
  两个签名封装分别标明旧、新策略的版本和套件，不携带公钥。
