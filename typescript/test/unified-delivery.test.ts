import { secp256k1 } from '@noble/curves/secp256k1.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { describe, expect, it } from 'vitest'
import {
  createContentRequest, createFileQuote, decodeContentRequest, inspectFileQuoteReference,
  inspectSellerDeliveryRequest, prepareBuyerContentRequest, prepareSellerDelivery,
  verifyContentDelivery, verifyBuyerDelivery,
  type FileQuoteTerms, type PureFunctionFacts, type Signer, type SigningRequest
} from '../src/index.js'

class TestSigner implements Signer {
  readonly #privateKey: Uint8Array
  constructor (byte: number) { this.#privateKey = Uint8Array.from({ length: 32 }, () => byte) }
  publicKey (): Uint8Array { return secp256k1.getPublicKey(this.#privateKey, true) }
  async sign (request: Readonly<SigningRequest>): Promise<Uint8Array> {
    return secp256k1.sign(request.digest, this.#privateKey, { prehash: false, lowS: true, format: 'der' })
  }
}

const buyer = new TestSigner(0xb1)
const seller = new TestSigner(0xa1)
const now = Math.floor(Date.now() / 1000)
const facts: PureFunctionFacts = { nowUnixSeconds: BigInt(now) }

function fixture (blockCount = 2) {
  const blocks = Array.from({ length: blockCount }, (_, i) => new Uint8Array(100).fill(7 + i * 2))
  // 空文件种子是空字节数组，其 SHA-256 即报价 seed_hash（wire 强制规则）。
  const seed = blockCount === 0 ? new Uint8Array(0) : new Uint8Array(64)
  blocks.forEach((block, i) => seed.set(sha256(block), i * 32))
  return { seed, seedHash: sha256(seed), blocks }
}

function terms (seedHash: Uint8Array, overrides: Partial<FileQuoteTerms> = {}): FileQuoteTerms {
  return {
    seedHash,
    buyerPublicKey: buyer.publicKey(),
    seedPriceSatoshis: 0n,
    fullBlockPriceSatoshis: 0n,
    tailPriceSatoshis: 0n,
    fileSizeBytes: 200n,
    quoteExpiresAtUnixSeconds: BigInt(now + 3600),
    supportedArbiterPublicKeys: [],
    recommendedFilename: 'unified.bin',
    maxBlocksPerBatch: 64,
    mediaType: 'application/octet-stream',
    ...overrides
  }
}

describe('统一内容交付（Kind 5/6 按批计价）', () => {
  it('P01 全零报价：Seed 批次无授权直达，验货无付款责任', async () => {
    const { seed, seedHash } = fixture()
    const quote = await createFileQuote(seller, terms(seedHash))
    const prepared = await prepareBuyerContentRequest(facts, {
      quoteRaw: quote.bytes(), contentHashes: [seedHash], deliveryDeadline: BigInt(now + 600)
    }, buyer)
    const summary = await inspectSellerDeliveryRequest(facts, { quoteRaw: quote.bytes(), requestRaw: prepared.outbound.bytes() })
    expect(summary.paymentRequired).toBe(false)
    expect(summary.amountSatoshis).toBe(0n)
    expect(summary.contentRequestId).toEqual(summary.paymentAuthorizationID)
    const delivery = await prepareSellerDelivery(facts, {
      quoteRaw: quote.bytes(), requestRaw: prepared.outbound.bytes(), contentPayloads: [seed]
    }, seller)
    const verified = await verifyContentDelivery(facts, {
      authorization: prepared.authorization, deliveryRaw: delivery.outbound.bytes()
    })
    expect(verified.paymentRequired).toBe(false)
    expect(verified.amountSatoshis).toBe(0n)
    expect(verified.payloads).toEqual([seed])
    await expect(verifyBuyerDelivery(facts, {
      authorization: prepared.authorization, deliveryRaw: delivery.outbound.bytes()
    }, buyer)).rejects.toMatchObject({ code: 'state_conflict' })
  })

  it('P02 Seed 零价、Block 收费：Seed 批次无授权，Block 批次无授权被拒、有池才行', async () => {
    const { seed, seedHash, blocks } = fixture()
    const quote = await createFileQuote(seller, terms(seedHash, {
      seedPriceSatoshis: 0n, fullBlockPriceSatoshis: 100n, tailPriceSatoshis: 100n
    }))
    // Seed 批次零额：无需池。
    const seedPrepared = await prepareBuyerContentRequest(facts, {
      quoteRaw: quote.bytes(), contentHashes: [seedHash], deliveryDeadline: BigInt(now + 600)
    }, buyer)
    const seedSummary = await inspectSellerDeliveryRequest(facts, { quoteRaw: quote.bytes(), requestRaw: seedPrepared.outbound.bytes() })
    expect(seedSummary.paymentRequired).toBe(false)
    // Block 批次正额且无池：买方拒绝构造。
    await expect(prepareBuyerContentRequest(facts, {
      quoteRaw: quote.bytes(), contentHashes: [sha256(blocks[0]!)], deliveryDeadline: BigInt(now + 600), seed
    }, buyer)).rejects.toMatchObject({ code: 'state_conflict' })
    // 卖方拒绝无授权的正额请求（手工构造无授权 Block 请求）。
    const crafted = await createContentRequest(buyer, {
      fileQuoteTermsID: inspectFileQuoteReference(quote.bytes()),
      contentHashes: [sha256(blocks[0]!)],
      deliveryDeadlineUnixSeconds: BigInt(now + 600)
    })
    await expect(inspectSellerDeliveryRequest(facts, {
      quoteRaw: quote.bytes(), requestRaw: crafted.bytes(), seed
    })).rejects.toMatchObject({ code: 'invalid_evidence', field: 'price' })
  })

  it('零额请求携带付款授权被拒绝', async () => {
    const { seedHash } = fixture()
    const quote = await createFileQuote(seller, terms(seedHash))
    const crafted = await createContentRequest(buyer, {
      fileQuoteTermsID: inspectFileQuoteReference(quote.bytes()),
      contentHashes: [seedHash],
      deliveryDeadlineUnixSeconds: BigInt(now + 600),
      paymentAuthorization: {
        refundTemplateTxID: new Uint8Array(32).fill(9),
        paymentSequence: 3,
        sellerAmountAfterSatoshis: 0n
      }
    })
    await expect(inspectSellerDeliveryRequest(facts, {
      quoteRaw: quote.bytes(), requestRaw: crafted.bytes()
    })).rejects.toMatchObject({ code: 'invalid_evidence', field: 'price' })
  })

  it('P07 空文件：Seed 零价、Block 收费报价下仍无付款责任', async () => {
    const { seed, seedHash } = fixture(0)
    const quote = await createFileQuote(seller, terms(seedHash, {
      seedPriceSatoshis: 0n, fullBlockPriceSatoshis: 100n, tailPriceSatoshis: 100n, fileSizeBytes: 0n
    }))
    const prepared = await prepareBuyerContentRequest(facts, {
      quoteRaw: quote.bytes(), contentHashes: [seedHash], deliveryDeadline: BigInt(now + 600)
    }, buyer)
    const summary = await inspectSellerDeliveryRequest(facts, { quoteRaw: quote.bytes(), requestRaw: prepared.outbound.bytes() })
    expect(summary.paymentRequired).toBe(false)
    expect(summary.amountSatoshis).toBe(0n)
    const delivery = await prepareSellerDelivery(facts, {
      quoteRaw: quote.bytes(), requestRaw: prepared.outbound.bytes(), contentPayloads: [seed]
    }, seller)
    const verified = await verifyContentDelivery(facts, {
      authorization: prepared.authorization, deliveryRaw: delivery.outbound.bytes()
    })
    expect(verified.paymentRequired).toBe(false)
    expect(verified.payloads).toEqual([seed])
  })

  it('统一解码识别请求 ID 与授权存在性（四元新布局）', async () => {
    const { seedHash } = fixture()
    const quote = await createFileQuote(seller, terms(seedHash))
    const prepared = await prepareBuyerContentRequest(facts, {
      quoteRaw: quote.bytes(), contentHashes: [seedHash], deliveryDeadline: BigInt(now + 600)
    }, buyer)
    const outer = prepared.outbound.bytes()
    // 外层 [1,5,inner,sig]：inner 为四元数组，第四项为空字节串（无授权）。
    const { decodeCanonical } = await import('../src/cbor.js')
    const decodedOuter = decodeCanonical(outer) as unknown[]
    const inner = decodedOuter[2] as Uint8Array
    const unified = decodeContentRequest(inner)
    expect(unified.legacy).toBe(false)
    expect(unified.paymentAuthorization).toBeUndefined()
    expect(unified.contentHashes).toEqual([seedHash])
  })
})
