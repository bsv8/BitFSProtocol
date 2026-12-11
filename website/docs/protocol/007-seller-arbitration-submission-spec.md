---
id: 007-seller-arbitration-submission-spec
title: 007 · Seller arbitration submission specification
---

# 007 · Seller arbitration submission specification

The seller submits signed source context, buyer authorization and the exact
payload bundle. The arbiter validates and stores the evidence, then signs
the independently reconstructed two-output settlement and its Kind 9 receipt.
Arbitration is free.

## Wire documents

```text
kind-8-arbitration-request = [
  1, 8, arbitration_claim_cbor, seller_arbitration_claim_signature,
  content_payloads_cbor
]

arbitration_claim = [
  pool_output_satoshis, pool_output_locking_script, refund_template_raw,
  payment_authorization_cbor, buyer_payment_authorization_signature
]

kind-9-arbitration-response = [
  1, 9, arbitration_receipt_cbor, arbiter_arbitration_receipt_signature
]

arbitration_receipt = [arbitration_claim_id, arbiter_payment_transaction_signature]
```

`Claim` and `Receipt` contain no version or kind. All child documents are
deterministic CBOR embedded as `bstr`; decoders reject non-canonical bytes,
wrong array lengths, tags, indefinite lengths, and trailing bytes. The receipt contains exactly two fields.

The Seller message signature is:

```text
seller_arbitration_claim_signature =
    SignWireDocument(SellerKey, 1, 8, exact_claim_cbor)
```

The Receipt message signature is:

```text
arbiter_arbitration_receipt_signature =
    SignWireDocument(ArbiterKey, 1, 9, exact_receipt_cbor)
```

The Claim ID is `arbitration_claim_id = SHA-256(exact_claim_cbor)`, fixed at
32 bytes. It indirectly binds the exact Claim CBOR, the exact Buyer-signed
payment authorization, and the ordered content hashes. The transaction signature uses independent `ForkID|All` verification.
The receipt and transaction signatures are verified separately.


## Claim and custody validation

The pool locking script must be the exact compressed-key script in fixed
`[Buyer, Seller, Arbiter]` order:

```text
OP_2 PUSHDATA(33-byte Buyer) PUSHDATA(33-byte Seller)
PUSHDATA(33-byte Arbiter) OP_3 OP_CHECKMULTISIG
```

The Arbiter verifies the Buyer signature over the exact `terms_cbor`, derives
`RefundTemplateTxID = TxID(refund_template_raw)`, and compares it with the
Buyer-signed terms. It does not receive `OpeningProof`, `FundingTx`, fee rate,
previous state, candidate raw bytes, or a Seller transaction signature.

The exact payload child document must contain 1–64 non-empty payloads. Each
payload is canonical, within the MasterSeed block-size limit, in the exact
003 order, and has the corresponding SHA-256. One bad item rejects the whole
batch. Payloads are not copied into the Seller message signature; they are
bound through the Buyer-signed content hashes and through the Claim ID.

This source context is an offline Seller claim. The SDK does not prove that
the claimed amount/script belongs to an on-chain FundingTx output, is
confirmed, or remains unspent. A wrong source context makes the eventual
ForkID signature unusable and is the Seller's reconciliation risk.

## Independent candidate construction

`pool.BuildArbitrationPaymentFromClaim` accepts the source amount and script,
the refund template, the target sequence and the authorized seller amount.
It verifies the template and both role scripts, then preserves the template
miner fee when it builds the settlement:

```text
Input:   refund outpoint, target sequence, empty unlocking script
Outputs: Buyer = pool amount - refund miner fee - authorized seller amount
         Seller = authorized seller amount
LockTime: refund template locktime
```

An authorized seller amount above spendable capacity fails with
`CodeInsufficientBalance`. The buyer output may reach zero.

The Seller and Arbiter call this same core and require byte equality. The
Arbiter flow is two phase:

```text
arbiter.PrepareArbitration(rawKind8)
  -> application atomically persists exact Kind 8, Claim ID and payload bundle
  -> arbiter.SignPreparedArbitration(ctx, prepared, signer)
  -> persist/send exact Kind 9
```

The SDK has no database, object store, HTTP client, broadcaster, UTXO lookup,
or fee policy. Applications must retain exact request/response bytes for
idempotency plus custody retention and Buyer recovery. Replay is gated on
exact bytes, not the Claim ID alone: only an identical Claim ID with
identical exact Kind 8 bytes replays the saved response bytes without re-signing; a same-ID/different-exact-Claim input is a
hash-collision alarm; a same-Claim/different-outer-signature-or-payload input
is first fully re-validated (invalid variants are rejected
as evidence errors, fully valid variants are duplicate-evidence conflicts);
a different Claim ID gets its own record.

After receiving Kind 9, the Seller recomputes the Claim ID from its own Claim
bytes, recovers the Arbiter public key from the role-ordered pool script,
verifies the Receipt message signature through `VerifyWireDocument(1, 9, exact_receipt_cbor)`,
rebuilds the candidate from the claim, and verifies the
Arbiter transaction signature against it. Only then does it create its own
transaction signature and call `MergeArbitratedPoolSellerArbiterSignatures`.
The completed state pays the seller the buyer-authorized absolute amount.

## Retrieval boundary

007 itself ends when the exact canonical Kind 9 is persisted. How a buyer
retrieves custodied content is fixed separately by step 008 (Kind 10/11):
the SDK owns the wire shapes and signature domains there, while applications
own persistence, nonce deduplication, TLS transport, and retention.
