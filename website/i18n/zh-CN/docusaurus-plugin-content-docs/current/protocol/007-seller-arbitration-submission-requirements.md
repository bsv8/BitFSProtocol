---
id: 007-seller-arbitration-submission-requirements
title: 007 · 卖方仲裁提交要求
---

# 007 · 卖方仲裁提交要求

仲裁免费。服务离线验证 exact Kind 8，先持久化托管证据再签名，持久化后返回 exact Kind 9。相同证据重试时沿用原回执，已签决定继续绑定原始证据。

钱包验证仲裁身份并从 Claim 独立重建交易再补签。卖方按买方授权收款，买方收取扣除该付款和模板矿工费后的余额。买方之后可通过 Kind 10/11 鉴权并取回托管内容。

参见[协议规范](./007-seller-arbitration-submission-spec)和[角色工作流 API](../sdk/role-workflow-api)。
