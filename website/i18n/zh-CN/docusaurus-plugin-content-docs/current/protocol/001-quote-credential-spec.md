---
id: 001-quote-credential-spec
title: 001 · BitFS 报价凭证规范
---

# 001 · BitFS 报价凭证规范

## 编码、签名与哈希

所有结构使用 RFC 8949 core deterministic CBOR。报价是 wire Kind 1：固定五元外壳，卖方签名通过统一 `SignWireDocument(1, 1, ...)` 覆盖 exact `file_quote_terms_cbor`——类型化签名输入 `["bitfs/wire-signature", 1, 1, file_quote_terms_cbor]` 把版本和 Kind 与精确文档字节一起纳入认证。不存在对裸哈希的签名。

```text
kind-1-file-quote = [
    1,                                  ; wire-version，由 encoder 固定注入
    1,                                  ; wire kind
    file_quote_terms_cbor,
    seller_public_key,
    seller_file_quote_terms_signature   ; SignWireDocument(1, 1, ...)
]

file_quote_terms_id = SHA-256(file_quote_terms_cbor)
```

规范 CDDL 真值位于 [`spec/v1/wire-messages.cddl`](https://github.com/bsv8/BitFSProtocol/blob/main/spec/v1/wire-messages.cddl)。

## `FileQuoteTerms`

CBOR 数组位置固定如下：

| 位置 | 字段 | 实施要求 |
|---:|---|---|
| 0 | `seed_hash` | 必须为 32 字节。 |
| 1 | `buyer_public_key` | 仅该压缩公钥可接受并签署后续购买请求。 |
| 2 | `seed_price_satoshis` | seed 价格，单位 satoshi。 |
| 3 | `full_block_price_satoshis` | 完整块价格，单位 satoshi。 |
| 4 | `file_size_bytes` | 文件总字节数。 |
| 5 | `quote_expires_at_unix_seconds` | 报价失效 Unix 秒时间。 |
| 6 | `supported_arbiter_public_keys_cbor` | 仲裁公钥数组的独立 deterministic CBOR。 |
| 7 | `recommended_filename` | 经 sanitize 的展示建议；与其他条款一样由卖方签名。 |
| 9 | `media_type` | 卖方声明的规范小写 MIME（最多 255 字节，无参数）；签名及报价 ID 覆盖。 |
| 8 | `max_blocks_per_batch` | 卖方每批最大 Block 数；必填整数 1–64，计入签名和报价 ID，Seed 不计入。 |
| 10 | `tail_price_satoshis` | 清单末项 Hash 的报价（satoshi），由卖方签名；买方直接采用。 |

认证文档不携带版本或 Kind 字段。完整有序块清单仅来自已验证 seed 字节（`len(seed)/32` 个位置，保留重复）；`file_size_bytes` 仅为展示声明，不得决定归属、定价与完成。每个 payload 不超过一个 MasterSeed 块（256 KiB）。仲裁公钥数组可为空，但其中公钥不得为空或重复。`recommended_filename` 必须先通过 sanitize 规则再编码和签名；因为它进入条款，仅文件名不同的两份报价具有不同的 `file_quote_terms_id`。

## `SignedFileQuote`

SDK 类型携带 exact 子文档字节加卖方公钥与签名：

```text
file_quote_terms_cbor              ; 精确规范字节，绝不重编码
seller_public_key                  ; 验证条款统一签名
seller_file_quote_terms_signature  ; SignWireDocument(1, 1, ...)
```

验证时必须严格解码并确定性重编码 `file_quote_terms_cbor`，用恢复的卖方公钥验证统一签名，然后校验字段宽度、报价期限和仲裁者数组。客户端展示文件名时必须清理路径分隔符和控制字符；验证只检查收到的字段已满足同一 sanitize 规则，绝不静默改写。

## 后续引用与保存

003 付款授权只携带 `file_quote_terms_id`。卖方必须按该 ID 找到并重新验证原始报价凭证；双方必须保存完整报价凭证至关联付款结算与仲裁窗口结束。离线验证、迁移或仲裁时，完整报价凭证与后续凭证组成证据包。

## 尾块

报价携带末项 Hash 的 `tail_price_satoshis`，由卖方按本地文件计算并签名。尾价为 `ceil(完整块价 × 尾块字节数 / 262144)` 聪，整块尾与空文件按完整块价。买方与验证方对 seed 末项位置直接采用报价尾价，不得按 `file_size_bytes` 重算。命中末项的哈希（含它处重复）按尾价一次性计费；其余清单块按完整块价。该规则不是自动仲裁的唯一整数公式；005 中买方签出的累计金额是最终可执行金额。

## Go API

```go
// 直接私钥必须经唯一的 local signer 适配器进入；HSM/KMS 实现同一 Signer 接口。
sellerSigner, err := protocol.NewPrivateKeySigner(sellerPrivateKey)
arbiters := [][]byte{arbiterPublicKey}
supportedCBOR, err := content.EncodeSupportedArbiterPublicKeys(arbiters)
terms := &content.FileQuoteTerms{
    SeedHash:                       seedHash,
    BuyerPublicKey:                 buyerPublicKey,
    SeedPriceSatoshis:              10,
    FullBlockPriceSatoshis:         100,
    FileSizeBytes:                  fileSizeBytes,
    QuoteExpiresAtUnixSeconds:      expiresAtUnixSeconds,
    SupportedArbiterPublicKeysCBOR: supportedCBOR,
    RecommendedFilename:            "download.bin", // sanitize 后的唯一文件名来源
    MaxBlocksPerBatch:           4, // 卖方每批最多接受 4 个 Block
    TailPriceSatoshis:           tailPriceSatoshis, // 卖方按本地文件用 SellerTailPriceSatoshis 计算
}
signedQuote, err := content.NewSignedFileQuote(ctx, terms, sellerSigner)
outboundKind1, err := wire.EncodeFileQuote(signedQuote) // exact bytes：先持久化再发送
terms, err := content.VerifyFileQuoteEvidence(signedQuote)
quoteID, err := content.FileQuoteTermsID(signedQuote.FileQuoteTermsCBOR)
```

签名能力只经受约束的 `protocol.Signer` 端口进入；签名与验证都走固定的 `SignWireDocument` helper，调用方无需提供签名域、验签回调或曲线实现。时间敏感判断使用调用方显式事实（`protocol.Facts`）；SDK 绝不读钟。

`max_blocks_per_batch`（卖方每批最多接受的 Block 数）是报价的第九项必填整数，范围 1–64，进入卖方签名及报价 ID；Seed 不计入 Block 数，总内容条目仍不得超过 64。买方策略器可请求更少的块。0.4.0 在开发阶段保持 Wire v1，直接以九项报价替换旧八项报价，不设置默认值或兼容分支。

0.5.0 报价为十项，第十项 MIME 为必填；开发期 WireVersion 保持 1。
