---
id: 007-seller-arbitration-submission-spec
title: 007 · 卖方仲裁提交规范
---

# 007 · 卖方仲裁提交规范

卖方发送 exact Kind 8，携带 Claim、卖方签名和托管内容。Claim 绑定池输入、退款模板和买方付款授权。仲裁方验证身份、授权、内容和资金容量并持久化证据，再签署交易。

仲裁方从退款模板重建双输出结算。卖方收到授权累计金额，买方收到扣除矿工费和卖方金额后的余额。费用池锁定脚本仍绑定买方、卖方和仲裁方公钥，仲裁结算由卖方与仲裁方双签。

Kind 9 为 `[1, 9, arbitration_receipt_cbor, arbiter_arbitration_receipt_signature]`。规范回执为 `[arbitration_claim_id, arbiter_payment_transaction_signature]`。卖方根据原 Claim 验证回执签名和交易签名，通过后补签并广播。
