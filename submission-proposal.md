# MoonSAML 项目申报书

## 1. 项目名称
**MoonSAML**（Mooncakes 模块：`delicious486/moonsaml@0.1.0`｜参赛 GitHub ID：`delicious486`｜协议：`Apache-2.0`）

## 2. 项目简介
MoonSAML 是面向 MoonBit 生态的 **100% 纯用户态 Sans-IO** XML 安全与企业级单点登录协议栈，完整实现 **W3C C14N 1.0/1.1 与 Exclusive C14N（RFC 3741）**、**W3C XML-DSig 1.1**、**形式化 Anti-XSW（1–8）防签名包装验证器**及 **OASIS SAML 2.0** 核心协议。项目零 FFI、零操作系统依赖，同一份源码无修改编译通过 `wasm-gc`、`wasm`、`js`（浏览器 / Node.js / Edge Workers）与 `native`（Windows / macOS / Linux）四后端；核心能力已通过 Python `lxml` / `signxml` / OpenSSL（原生与 Node.js 双产物）及 Go `goxmldsig` 独立差分预言机 100% 互通校验，并已发布 `v0.1.0` 至 Mooncakes 通过公网四后端独立消费验证。

## 3. 项目方向与通用性说明
- **项目方向**：企业级身份认证（IAM / SSO）与 XML 数字签名安全基础库（原创基础设施）。
- **通用性与生态增量**：SAML 2.0 及底层 Exc-C14N / XML-DSig 是企业 SSO（Okta、Entra ID、Keycloak）、高校/政务身份联盟与电子签章体系的通用标准，传统方案强绑定 `libxml2`/`xmlsec1` C 库，难以在浏览器 WASM/JS 或跨平台无驱环境部署，且历史上频发 XSW 1–8、注释注入（CVE-2017-11427）与 XXE 漏洞。2026-12-23 全量扫描 Mooncakes 本地索引（4,546 个活跃模块）及 GitHub 检索均无重合实现；MoonSAML 拆分为独立可复用的 `xml`、`c14n`、`xmldsig`、`security`、`saml` 子包，既可直接支撑 SAML 2.0 接入，也可将 `c14n`/`xmldsig` 独立复用于 SOAP、OFD/电子发票及通用 XML 签章场景。

## 4. 预期使用场景（3 个完整端到端场景）
1. **SP 发起签名登录请求（HTTP-Redirect 绑定）**：输入 SP 配置（`issuer`/`acs_url`/`destination`）与 ECDSA/RSA 私钥 → `build_authn_request` 生成 `<samlp:AuthnRequest>`，`encode_redirect_query` 执行 RFC 1951 Raw DEFLATE 压缩与 OASIS §3.4.4.1 精确顺序的 ASN.1 DER 查询签名 → 输出可直接 302 跳转 IdP 的签名 URL，对端通过带解压字节上限（`max_inflated_bytes`）的 `decode_and_verify_redirect_query` 验签解包。
2. **零信任服务端 / 浏览器 / 边缘网关验证 SAML 响应（HTTP-POST 绑定）**：输入 IdP `EntityDescriptor` 元数据、Base64 `SAMLResponse` 与 `ValidationPolicy`（受众、签发者、接收者、`InResponseTo`、时钟偏移、已见断言 ID）→ `parse_idp_metadata` 提取 X.509 SPKI 与 SHA-256 指纹，`verify_saml_response` 先经只读 `VerifiedSamlTree` 强制“先密码学验签、再从已验证规范化字节重解析”阻断从未验签 DOM 读属性，再校验全部策略与防重放 → 输出结构化 `VerifiedAssertion`（含 `name_id`、多值属性与双签状态）。
3. **SAML 报文安全审计与 XSW 攻击检测（API / JSON / CLI 三层一致）**：输入可疑 SAML XML 与可信 IdP 证书 → `audit_saml_response` 或跨端 JSON 接口 `eval_json_command` 执行 Anti-XSW 1–8 拓扑检测、全局重复 ID 扫描、身份节点注释注入与 XXE `<!DOCTYPE>` 阻断 → 输出携带攻击分类 `FindingKind` 与精确源码字节/行列 `Span` 的结构化 `AuditReport`。

## 5. 核心功能与工程边界
- **已交付核心包（v0.1.0，核心库 4,900 SLOC + CLI 144 SLOC + 单元测试 788 SLOC）**：
  - `xml`：抗 XXE/DTD 命名空间感知 DOM、源码 `Span`、全局重复 ID 扫描与注释注入检测；
  - `c14n`：W3C Inclusive C14N 1.0/1.1 & Exclusive C14N 1.0，显式 Unicode 码点排序、`InclusiveNamespaces PrefixList`（含 `#default`）与 Inclusive 子树祖先 `xml:*` 继承；
  - `xmldsig`：Enveloped 签发与验签（RSA-2048 SHA-256/384/512、ECDSA P-256/P-384 IEEE P1363 原始 `r||s`）、X.509/PKCS#8/SEC1 解析、常量时间摘要比较、默认禁 SHA-1；
  - `security`：形式化 Anti-XSW 1–8 审计与 `VerifiedSamlTree` 只读类型隔离；
  - `saml`：`AuthnRequest`、`Response`/`Assertion`、`ValidationPolicy`、IdP/SP Metadata、HTTP-POST 与签名 HTTP-Redirect；
  - 根门面与 `cmd/moonsaml`：统一导出、纯 Sans-IO JSON 命令引擎及 4 后端一致 CLI（`demo`/`c14n`/`eval-json`）。
- **明确不做项（v0.1.0 边界）与后续计划**：暂不含 XML Encryption（`EncryptedAssertion`）、SOAP/Artifact 绑定、Single Logout 与 PKIX CA 链/CRL/OCSP 吊销校验（采用 SAML 标准 IdP Metadata 证书固定信任模型）；重放缓存由宿主按 Sans-IO 边界维护。后续 `v0.2` 计划按需扩展 SLO、`AuthnRequest` XML-DSig 签名与 SP Metadata 解析。

## 6. 原创 / 移植分类说明
**原创项目**（基于 W3C C14N / XML-DSig 1.1、RFC 3741、OASIS SAML 2.0 公开规范纯 MoonBit 独立设计与实现，非对其他语言源码的移植）。编码、测试与文档环节使用了 AI 编程助手协作，架构边界、规范核验、外部独立预言机对拍与后续开源维护均由作者 `delicious486` 负责。

## 7. 复用上游库与外部对照参考（来源与许可证）
本项目非移植项目，不搬运外部代码；仅在 `moon.mod` 中依法组合复用 2 个纯 MoonBit 社区底层包（完整声明见 `NOTICE` 与 `THIRD_PARTY_NOTICES.md`）：
- **`gaato/deflate@0.4.1`**（RFC 1951 Raw DEFLATE）：https://mooncakes.io/docs/gaato/deflate ｜`Apache-2.0`
- **`moonbitstack/mooncrypt@0.5.5`**（SHA-2/SHA-1、RSA、ECDSA、ASN.1/PEM）：https://mooncakes.io/docs/moonbitstack/mooncrypt ｜`Apache-2.0`
- **独立外部测试预言机（仅测试脚本调用，非库依赖）**：Python `lxml`（BSD-3-Clause）、`signxml`（Apache-2.0）、`cryptography`（Apache-2.0/BSD-3-Clause）与 Go `russellhaering/goxmldsig`（Apache-2.0）。

## 8. GitHub 仓库与交付链接
- **GitHub 仓库**：https://github.com/delicious486/moonsaml （含 `v0.1.0` Release：https://github.com/delicious486/moonsaml/releases/tag/v0.1.0 ）
- **Mooncakes 正式包**：https://mooncakes.io/docs/delicious486/moonsaml （`delicious486/moonsaml@0.1.0`，SHA-256 `104c088a884377e71a2636863ef92b96c5d9abd59791d15f3e7f998ca31a27bb`）
- **公开 CI（全绿）**：https://github.com/delicious486/moonsaml/actions/runs/51338583484 （Linux/Windows 4 后端 + Python & Go 差分预言机全通过；本地 4 后端 `23/23` + 公网 `moon add` 独立消费 `1/1` 全通过）
- **提交记录说明**：当前仓库包含 **6 次真实有效提交**（因本地全阶段开发闭环后才绑定新账号 `delicious486` 首次推库，未进行任何空提交、重复提交或无意义拆分凑数；后续将随 `v0.2` 真实功能增量持续提交）。
