---
id: 007-seller-arbitration-submission-requirements
title: 007 · Seller arbitration submission requirements
---

# 007 · Seller arbitration submission requirements

When delivery has been made and the buyer payment is unavailable, the seller
may ask the configured arbiter to validate and retain the delivered content
and co-sign the settlement. Arbitration is free.

## Required evidence

The Seller MUST send exactly the five-element Kind 8 request. Its Claim
contains only:

- the claimed pool output satoshis and exact role-ordered P2MS locking script;
- the canonical unsigned RefundTx raw bytes;
- the exact Buyer-signed 003 payment authorization document and Buyer signature.

The outer request separately carries the Seller message signature
`SignWireDocument(1, 8, exact_claim_cbor)` and the canonical 1–64 item
`content_payloads_cbor`.
It MUST NOT contain OpeningProof, FundingTx, fee rate, previous state,
candidate raw bytes, `RefundTemplateTxID` as a duplicate field, or a Seller
transaction signature.

The Claim locking script fixes the role order `[Buyer, Seller, Arbiter]`.
The SDK validates the Buyer signature, RefundTx ID against the terms, output
shape, source arithmetic, payload count/order/size/hash, and all canonical
CBOR. It does not claim to validate on-chain UTXO existence, confirmation, or
unspent status; a wrong Seller source context is recorded by the application
as an unspendable-source reconciliation failure.

## Arbiter boundary

The Arbiter MUST validate evidence and the arbitration amount offline. It does
not connect to the BSV network, query UTXOs, confirmations or block height, or
broadcast transactions. A passed delivery deadline or mature refund lock does
not invalidate otherwise correct custody evidence.

The arbiter independently reconstructs the settlement from the refund template
and buyer authorization. The seller receives the authorized amount and the
buyer receives the remainder after the template miner fee. Insufficient pool
capacity returns `CodeInsufficientBalance`.

```text
raw Kind 8 -> arbiter.PrepareArbitration(rawKind8)
  -> persist exact request, Claim ID and custody payload
  -> arbiter.SignPreparedArbitration(ctx, prepared, signer)
  -> persist/send exact Kind 9
```

Prepare returns the exact Kind 8, reconstructed candidate and Claim ID.
Signing revalidates all three and only then calls the signer. The resulting
Kind 9 is stored with the original evidence.

The Receipt binds the Claim ID and the exact
`ForkID|All` transaction signature under the ordinary message signature
`SignWireDocument(1, 9, exact_receipt_cbor)`. The Receipt message signature and the
transaction signature are separate credentials; neither can substitute for the
other.

Replay is keyed by the Claim ID but gated on exact bytes. After
strict-decoding an inbound Kind 8 and deriving its Claim ID:

1. Identical Claim ID and identical exact Kind 8 bytes replay the persisted
   response verbatim without re-signing;
2. the same Claim ID with different exact Claim bytes is a hash-collision
   alarm that stops automation without overwriting records;
3. the same exact Claim but a different outer Seller signature or payload
   bundle must first be fully re-validated via
   arbiter.PrepareArbitration — validation failure rejects the input as invalid evidence
   and never raises a collision alarm, while a fully valid variant is recorded
   as a duplicate-evidence conflict that stops automation;
4. a different Claim ID creates an independent custody record.

## Seller completion

The Seller MUST rebuild the same two-output candidate from the Claim after receiving Kind 9. It recomputes the Claim
ID from its own Claim bytes, verifies the Claim, Buyer terms signature,
Receipt message signature (with the Arbiter key recovered from the role-ordered
pool script), and Arbiter transaction signature before creating its own
transaction signature. It then merges only through
`MergeArbitratedPoolSellerArbiterSignatures`. Broadcasting, reconciliation,
retention, and idempotency are application responsibilities. Buyer retrieval
wire and signatures are fixed by the SDK through step 008 (Kind 10/11); the
application still owns persistence, nonce deduplication, TLS transport, and
retention. Any tampering with the Claim ID, transaction signature,
or receipt signature rejects the whole response.
