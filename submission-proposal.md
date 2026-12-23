# MoonSAML 参赛提案

---

## 1. 基本信息

- **项目名称**：MoonSAML
- **申报方向**：原创项目（MoonBit 生态企业级身份认证与 XML 安全基础设施）
- **GitHub ID**：`delicious486`
- **GitHub 仓库**：https://github.com/delicious486/moonsaml
- **Mooncakes 模块**：`delicious486/moonsaml`（`v0.1.0`，已发布：https://mooncakes.io/docs/delicious486/moonsaml ）
- **开源协议**：Apache-2.0

---

## 2. 项目定位与要解决的问题

SAML 2.0 仍是企业 SSO（Okta、Microsoft Entra ID、Keycloak、高校与政务身份联盟）的核心协议，但其底层依赖的 **W3C Exclusive C14N（RFC 3741）**、**XML-DSig 1.1** 与 **Anti-XSW（XML Signature Wrapping）** 实现复杂度极高且历史上高危漏洞频发（Somorovsky XSW 1–8、CVE-2017-11427 注释注入、XXE）。

MoonBit 生态此前缺乏独立的 XML 规范化、XML 数字签名与 SAML 2.0 协议栈。**MoonSAML** 以 **100% 纯用户态 Sans-IO** 架构补齐这一空白：零 FFI、零操作系统驱动依赖，同一份代码可无修改编译运行于 `wasm-gc`、`wasm`、`js`（浏览器 / Node.js / Edge Workers）与 `native`（Windows / macOS / Linux）。

---

## 3. 核心架构与功能范围

项目划分为 6 个公开库包与 1 个跨后端 CLI 包（核心库与 CLI 共 5,044 SLOC，单元测试 788 SLOC）：

1. **`xml`**：抗 XXE / 实体扩展攻击的 XML 1.0 命名空间感知 DOM 解析器，强制拒绝 `<!DOCTYPE>`、`<!ENTITY>`、重复属性、未绑定前缀与超限嵌套，记录精确源码 `Span`，并提供全局重复 ID 扫描与身份节点注释注入检测。
2. **`c14n`**：完整实现 W3C Canonical XML 1.0/1.1 与 Exclusive C14N 1.0（RFC 3741），采用显式 Unicode 码点字典序排序（规避 MoonBit `String::compare` 短字典序差异），支持 `InclusiveNamespaces PrefixList`（含 `#default`）、Inclusive 子树祖先 `xml:*` 属性继承与 Enveloped 签名节点剔除。
3. **`xmldsig`**：W3C XML-DSig 1.1 验证与 Enveloped 签名（RSA-2048 PKCS#1 v1.5 SHA-256/384/512、ECDSA P-256/P-384 IEEE P1363 原始 `r||s` 格式），支持 X.509 DER/PEM/Base64 SPKI 与 SHA-256 指纹提取、PKCS#8/PKCS#1/SEC1 私钥解析、常量时间摘要比较，默认禁用 SHA-1 并支持显式 opt-in。
4. **`security`**：形式化 Anti-XSW（1–8）与注释注入审计器，输出携带源码 `Span` 的结构化 JSON `AuditReport`；通过不透明类型 `VerifiedSamlTree` 强制“先密码学验签、再从已验证规范化字节重解析”原则，在类型层面阻断从未验签 DOM 误读身份字段的经典漏洞。
5. **`saml`**：OASIS SAML 2.0 Core（`AuthnRequest`、`Response`/`Assertion`、`ValidationPolicy` 时间窗/时钟偏移/受众/签发者/接收者/`InResponseTo`/防重放）、IdP/SP Metadata（`EntityDescriptor`）、HTTP-POST 与带签名 HTTP-Redirect（带 `max_inflated_bytes` 上限的 RFC 1951 Raw DEFLATE + RSA/ECDSA ASN.1 DER 查询签名）。
6. **根包 Facade + `cmd/moonsaml`**：提供统一导出、纯 Sans-IO JSON 命令接口（`eval_json_command`）以及 4 后端一致的 CLI（`demo` / `c14n` / `eval-json`）。

---

## 4. 关键验证证据（本地已完成）

- **4 后端全量测试**：`moon check --deny-warn`（0 警告）与 `moon test` 在 `wasm-gc`、`wasm`、`js`、`native` 全部 `23/23` 通过（20 个单元测试 + 3 个 `README.mbt.md` 文档测试），`wasm-gc`/`native` `--release` 模式同样 `23/23` 通过；4 后端 `cmd/moonsaml -- demo` 输出逐字节一致。
- **跨生态独立差分预言机（原生二进制 & JS 产物双验证）**：使用 Python `lxml 6.2.1` + `signxml 5.6.1` + `cryptography 51.0.1`（OpenSSL）对 `_build/native/release/.../moonsaml.exe` 与 `node _build/js/release/.../moonsaml.js` 执行完整差分测试，全部 100% 通过：
  - `20/20` `lxml` C14N / Exc-C14N 逐字节一致 + `2` 条 W3C 规范子集向量（验证过程中额外定位并记录了 `lxml` 在 `#default` 与 `_fakeRootDoc` 上的两处实现偏差）；
  - `6` 组 `signxml → MoonSAML` 与 `5` 组 `MoonSAML → signxml` 双向 XML-DSig 互通 + OpenSSL RSA-SHA1 默认拒绝/显式允许 + 篡改/错密钥负例；
  - IdP Metadata 指纹校验、双向 HTTP-Redirect（Raw DEFLATE + RSA/ECDSA DER）以及 `10/10` 真实 `signxml` 签名武器化攻击（XSW 1–8 + Comment Injection + XXE）全部拦截。
- **独立消费者归档验包**：`moon package` 生成干净归档（40 个文件，79,261 字节），解压后在独立消费者模块中导入全部 6 个公开包并通过 4 后端 `moon check --deny-warn` 与 `moon test`；敏感信息扫描 0 泄漏。
- **GitHub Actions 远端 CI 与 Go 预言机实测通过**：CI 运行 https://github.com/delicious486/moonsaml/actions/runs/51331128076 中，`ubuntu-latest` 4 后端矩阵、`windows-latest` 4 后端矩阵以及 **Python + Go（`goxmldsig`）独立差分预言机任务**均已全部绿灯通过；`delicious486/moonsaml@0.1.0` 已成功发布至 Mooncakes 并可通过 `moon search moonsaml` 检索。

---

## 5. 依赖与合规说明

仅引入 2 个纯 MoonBit `Apache-2.0` 依赖（`gaato/deflate@0.4.1`、`moonbitstack/mooncrypt@0.5.5`），均支持 4 后端零 FFI；已提供完整 `LICENSE`、`NOTICE`、`THIRD_PARTY_NOTICES.md`。

---

## 6. 已知边界（v0.1.0）

暂不包含 XML Encryption（`xenc:EncryptedAssertion`）、SOAP/Artifact 后端绑定、Single Logout 以及 X.509 PKIX CA 链/CRL/OCSP 校验证书吊销（采用 SAML 2.0 标准的 IdP Metadata 证书固定信任模型）；重放缓存持久化按 Sans-IO 边界由宿主注入 `seen_assertion_ids`。
