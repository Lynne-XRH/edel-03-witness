# edel-03-witness / 过程凭证协议 v0.1

一个 `.witness.json` 文件对应一次签发。正文单独传递。验真分别核对签名和记录的一致性、正文与签发版本的一致性，并对记录的输入行为进行分类。**通过验真不能证明作者是人、内容原创或创作发生在某一时刻。**

## 1. 数据与编码

凭证为 UTF-8 JSON 对象，文件上限 16 MiB。下列对象的字段一律必填，拒绝额外字段、重复键、浮点数及非有限值。计数为非负整数，不接受布尔值。字节串用小写十六进制表示。正文为非空 UTF-8，最大 4 MiB。正文保留换行、空格、BOM、零宽符号和双向控制字符，不做 Unicode 规范化。长度和编辑下标按 Unicode 码点计算。

| 顶层字段 | 约束或含义 |
| --- | --- |
| `protocol` | 固定为 `edel-03-witness/0.1` |
| `source` | `LIVE` 表示现场采集，`REPLAY` 表示预设事件回放 |
| `session` | 独立随机 16 字节 |
| `beacon` | 第 2 节所述信标对象 |
| `steps` | 按提交顺序排列的 1 至 30,000 个检查点 |
| `head` | 最后一个检查点的 `link` |
| `paste_ranges` | 最终正文中仍保留的粘贴区间，形如 `[[2,5],[7,9]]` |
| `summary` | 第 4 节所述统计对象 |
| `body_sha256` | 最终正文原始字节的 SHA-256 |
| `final_nonce` | 最后一个检查点的随机数，32 字节 |
| `public_key` | Ed25519 原始公钥，32 字节 |
| `signature` | Ed25519 签名，64 字节 |

记 `C(x)` 为对象的规范 JSON 字节。对象键递归按字典序排列，数组顺序不变，整数十进制最短表示，不加空白。合法凭证的键和值字符串都限于 ASCII 且无须转义。Python 参考编码为 `json.dumps(x, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")`。因此改变凭证文件的缩进不影响验证，改变正文的缩进会影响验证。

## 2. 信标与链头

`H` 为 [SHA-256](https://doi.org/10.6028/NIST.FIPS.180-4)，以下公式中的摘要和随机数均为原始字节，写入 JSON 时才转为十六进制。`||` 表示拼接，`00` 表示单个空字节。

```text
D(tag) = ASCII("edel-03-witness/0.1") || 00 || ASCII(tag) || 00
L₀ = H(D("genesis") || C(header))
```

`header` 只含顶层的 `protocol`、`source`、`session`、`beacon`。会话开始时选定信标。信标恰含以下三项。

| `kind` | `reference` | `hash`（32 字节） |
| --- | --- | --- |
| `SIMULATED_BEACON` | 固定字符串 `local-v1` | `H(D("beacon") \|\| ASCII("local-v1"))` |
| `BITCOIN_BLOCK_HASH` | 区块高度 | 公开显示的区块哈希，按显示顺序录入 |
| `DRAND_RANDOMNESS` | 轮次 | 对应轮次的 `randomness`，直接录入 |

外部信标的引用为 1 至 16 位十进制数字字符串。核对前应在约定网络上独立取得该高度的[比特币区块哈希](https://developer.bitcoin.org/reference/block_chain.html)或该轮次的 [drand 随机值](https://docs.drand.love/docs/cryptography/)。`--beacon-hash` 仅比较外部值并拒绝模拟信标。v0.1 不验证区块链、drand 签名、网络身份或引用与哈希的对应关系。

模拟信标没有授时能力。即便独立核对了不可预测的真实信标，也只能推断包含该值的承诺通常在该值可知之后形成。旧文可事后补录，凭证也没有公开发布回执，无法证明正文在某个时间之前已存在。

## 3. 记录、签发和复核

本地记录器从空文档和空来源标记序列开始。输入事件为 `{op,start,end,text,at_ms}`，用 `text` 替换当前正文的半开区间 `[start,end)`。输入与粘贴须插入非空文本，删除须移除非空区间，跳转须为空区间且不插入内容。每次编辑后正文不得超过 4 MiB。各码点的来源标记随对应字符一起插入或删除。只将 `paste` 插入的码点标为粘贴。原始事件不写入凭证。

每个事件生成一个检查点。下表给出其全部字段。

| 字段 | 生成规则 |
| --- | --- |
| `at_ms` | 会话内非递减的毫秒偏移，范围 0 至 2³¹−1 |
| `typed`、`pasted` | 分别记录 `type`、`paste` 的插入码点数，其余取 0 |
| `deleted` | `end - start`，含替换时被移除的字符 |
| `jump` | `jump` 事件取 1，其他事件取 0 |
| `state` | 编辑后的文档承诺，32 字节 |
| `link` | 此检查点的链摘要，32 字节 |

为每个检查点独立生成 32 字节安全随机数 `rᵢ`，包括光标跳转。令 `Bᵢ` 为当时完整文档的 UTF-8 字节，`Pᵢ` 为删除 `link` 字段后的检查点，`U` 为删除顶层 `signature` 字段后的完整凭证。

```text
stateᵢ = H(D("state") || rᵢ || Bᵢ)
Lᵢ     = H(D("step") || Lᵢ₋₁ || C(Pᵢ))
linkᵢ  = Lᵢ
head   = Lₙ
body_sha256 = H(Bₙ)
final_nonce = rₙ
signature   = Ed25519.Sign(sk, D("signature") || C(U))
```

使用 [RFC 8032 的纯 Ed25519](https://www.rfc-editor.org/rfc/rfc8032#section-5.1)，签名前不另做预哈希。复核时验证字段、签名、全部链路、末端链头以及第 4 节的计数和摘要。指定 `--public-key` 时同时核对独立取得的公钥。若提供正文，须再验证字节上限、码点数、`body_sha256` 和用 `final_nonce` 重算的末节点 `state`。`inspect` 不提供正文，因而仅报告凭证自洽性。

## 4. 统计与判定顺序

依次读取每个检查点的 `typed, pasted, deleted, jump`，记为 `t,p,d,j`。要求 `t,p ≤ 4,194,304`。禁止同时键入和粘贴。跳转要求三个计数全零，其他事件至少一个计数非零。字符数 `N` 和存留粘贴数的下界 `lo`、上界 `hi` 从 0 开始。要求 `d ≤ N`，按以下次序更新，更新后的 `N` 不得超过 4,194,304。

```text
N  = N + t + p − d
lo = max(0, lo − d) + p
hi = min(N − t, hi + p)
```

最终 `N > 0`。`paste_ranges` 按起点升序列出所有连续粘贴区间，每项满足 `0 ≤ start < end ≤ N`，相邻区间必须合并，区间不可重叠。令 `P` 为所有区间长度之和，要求 `lo ≤ P ≤ hi`。删除的引用不会计入最终占比。

| `summary` 字段 | 复算方法 |
| --- | --- |
| `chars`、`checkpoints`、`duration_ms` | `N`、检查点数、最后一个 `at_ms` |
| `pasted_chars`、`paste_bp` | `P`、`floor(10000 × P / N)`，百分比为 `paste_bp / 100` |
| `typed_chars`、`deleted_chars`、`jumps` | 历次 `t`、`d`、`j` 分别求和 |
| `interval_cv_bp` | 相邻键入事件间隔的总体变异系数，以万分之一为单位向下取整 |

仅筛选 `typed > 0` 的事件，计数为 `K`。对其相邻时间差 `g`，记差值个数为 `m`，总和为 `S`。无差值时 `interval_cv_bp = null`，有差值且 `S = 0` 时取 0，其他情况按下式计算。实现应使用足够宽的整数。

```text
interval_cv_bp = isqrt((m × Σ(g²) − S²) × 100000000) // S
```

按表格顺序取首个命中项。判定由验证端复算，不写入签名凭证。

| 裁决 | 条件 |
| --- | --- |
| `TAMPERED` | 凭证格式、必检项或调用方指定的核对项失败 |
| `BURST_INJECTION` | `2P ≥ N`，或 `K = 1` 且 `N ≥ 32` |
| `MECHANICAL_PACING` | `K ≥ 12`、删除总数为零且 `interval_cv_bp ≤ 500` |
| `INSUFFICIENT_EVIDENCE` | `K < 4` 或最后时间偏移为 0 |
| `MIXED_WITH_QUOTES` | `P > 0`，同时报告仍来自粘贴的比例 |
| `VERIFIED_INCREMENTAL` | 以上条件均未命中 |

仅第一项表示验证失败。只改正文时，原凭证自身的签名和链仍可能通过，正文比对失败使总裁决为 `TAMPERED`。该标签也可能来自拿错文件或公钥，不能据此推断恶意。输入法整句上屏、辅助输入设备和整段引用都可能触发行为规则，凭证不能鉴别粘贴内容的作者。

## 5. 威胁模型与隐私

- **密钥与身份。** `./start.sh` 启动的本地服务默认使用 `.witness/ed25519.key`。该文件以 0600 权限保存未加密的 32 字节种子。不要共享或提交它。持有密钥的人可重签任意过程。只信任凭证内的公钥时，攻击者可换用自己的密钥签发一份新凭证。
- **过程真实性。** 链把检查点次序、统计与承诺绑定到签名。中间随机数和草稿均不随凭证发布，验真者无法打开中间承诺、逐字复演编辑或独立确认粘贴位置。恶意记录器可以虚报事件、时间和 `source`。高仿真机器人可再现自然停顿和回删，纯软件无法据此证明有人操作。四个剧场场景使用预设事件及虚拟时间，均标记为 `REPLAY`。
- **隐私边界。** 凭证不含正文、删除文本、剪贴板明文或光标坐标。仍会暴露编辑时间、长度变化、粘贴区间及可关联的公钥。已知候选正文可与公开摘要比对。若先后导出多个版本，每份已签发版本的末节点仍可单独核对。浏览器撤销历史、输入法缓存、进程内存和受控设备上的本地监控超出凭证保护范围。

## 6. 可验算示例

以下使用 RFC 8032 第一个测试密钥和固定随机数，仅供互操作测试。把 JSON 保存为 `sample.witness.json`，正文文件只含一个“光”字（UTF-8 `e5 85 89`），无末尾换行。起始摘要 `L₀` 为 `d213adea5028b82bc72a1344b617795534c902ec9d670b4adbe995d38b13058e`。预期校验通过，裁决为 `BURST_INJECTION`。

```json
{
  "protocol": "edel-03-witness/0.1",
  "session": "00000000000000000000000000000000",
  "source": "REPLAY",
  "beacon": {
    "kind": "SIMULATED_BEACON",
    "reference": "local-v1",
    "hash": "ef9067d43084f189d8191268f12ec156f323aae7ef2d381366b60610762a412b"
  },
  "steps": [{
    "at_ms": 0, "typed": 0, "pasted": 1, "deleted": 0, "jump": 0,
    "state": "b5f37c025c686721909d742ee16b69f9772c28652ed53a59def552e2461fadb1",
    "link": "aee1385b590da21001a72fb580554152e444a2221222ba46df44e3312bd2854c"
  }],
  "head": "aee1385b590da21001a72fb580554152e444a2221222ba46df44e3312bd2854c",
  "paste_ranges": [[0, 1]],
  "summary": {
    "chars": 1, "checkpoints": 1, "duration_ms": 0, "pasted_chars": 1,
    "paste_bp": 10000, "typed_chars": 0, "deleted_chars": 0,
    "jumps": 0, "interval_cv_bp": null
  },
  "body_sha256": "bf728630db0bf67cd361183d90aa3aba0cbb793961244f2127fe3054a5e2cede",
  "final_nonce": "1111111111111111111111111111111111111111111111111111111111111111",
  "public_key": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
  "signature": "0014d64a7aa34e176cbd4bb779f5a05dcd9f588572a28743a01df36b992b7e48451f1613679a41909ac8fcd10399b6411b04da30ac57409d8f1470d377cde00f"
}
```
