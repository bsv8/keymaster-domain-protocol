# Keymaster Domain Protocol

Keymaster Domain v1 的 Go 和 TypeScript 协议库。提供单段名称规范化、压缩公钥验证、主要名称选择和公开 API 数据结构。

- Go module 为 `github.com/bsv8/keymaster-domain-protocol`。
- TypeScript 包为 `keymaster-domain-protocol`。源码联调先运行 `pnpm install --frozen-lockfile`。
- 公开接口见工程仓的 [v1 协议正文](../BSV8_Engineering/docs/keymaster-domain-protocol/README.md)。

首次注册使用跨语言的二进制报价载荷和 secp256k1 签名。Go 可从付款脚本解析和验签，TypeScript 核对报价字段、脚本和 Publisher 公钥。

`POST /v1/owners/profiles` 的 Go 和 TypeScript 类型包含按公钥返回的主要域名、公开文本和图片引用。每批最多 1,000 项，查无资料的条目携带独立错误。`profilefeed` 定义通过 SSP 投递的签名 Profile 更新。
