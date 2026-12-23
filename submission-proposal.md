# MoonSAML 参赛提案

---

## 1. 基本信息

- **项目名称**：MoonSAML
- **版本**：`v0.1.0`
- **材料日期**：2026-12-23
- **申报方向**：原创项目（基于 W3C / OASIS 公开标准的纯 MoonBit 协议与安全栈，复用社区 2 个纯 MoonBit `Apache-2.0` 底层包）
- **GitHub ID**：`delicious486`
- **参赛仓库**：https://github.com/delicious486/moonsaml
- **Mooncakes 模块**：`delicious486/moonsaml@0.1.0`（https://mooncakes.io/docs/delicious486/moonsaml ）
- **开源协议**：`Apache-2.0`

---

## 2. 项目定位、生态痛点与双向查重依据

**一句话定位**：面向企业级 SSO 与 XML 签章的 **100% 纯用户态 Sans-IO** W3C Exc-C14N / XML-DSig 1.1 / 形式化 Anti-XSW（1–8）/ OASIS SAML 2.0 协议栈，零 FFI、零 OS 依赖，同一份代码无修改运行于 `wasm-gc`、`wasm`、`js`（浏览器 / Node.js / Edge Workers）与 `native`（Windows / macOS / Linux）。

**要解决的工程痛点**：企业 SSO（Okta、Entra ID、Keycloak、高校/政务身份联盟）普遍依赖 SAML 2.0，其底层 XML 规范化与 XML-DSig 传统实现多绑定 `libxml2`/`xmlsec1`，既难以部署到浏览器 WASM/JS 或跨平台边缘环境，又在 SAML 验签环节频发 **XML Signature Wrapping（Somorovsky XSW 1–8）**、**注释注入（CVE-2017-11427）** 与 **XXE** 高危漏洞。

**双向查重依据（2026-12-23）**：
- 执行 `moon update` 扫描本地全量 Mooncakes 注册表（4,704 个索引 / 4,546 个活跃未撤回模块）及 `moon search saml` / `xmldsig` / `c14n`：相关重合实现为 **0**；
- GitHub 检索 `saml`/`xmldsig`/`c14n` + `language:MoonBit`：重合项目为 **0**；
- 底层依赖遵循不造重复轮子原则，直接复用 `gaato/deflate@0.4.1`（Apache-2.0，RFC 1951 Raw DEFLATE）与 `moonbitstack/mooncrypt@0.5.5`（Apache-2.0，SHA-2/SHA-1/RSA/ECDSA/ASN.1/PEM），全部核心研发聚焦在零重合的 XML 安全与 SAML 2.0 协议层。

---

## 3. 核心架构与 3 个端到端使用场景

项目由 6 个公开库包（`xml`、`c14n`、`xmldsig`、`security`、`saml`、根门面）与 1 个 4 后端 CLI 包（`cmd/moonsaml`）组成（库实现 4,900 SLOC，CLI 144 SLOC，单元测试 788 SLOC）：

1. **场景一：跨平台 SP 单点登录发起与签名重定向（HTTP-Redirect）**
   - **输入**：SP 配置（`issuer`、`acs_url`、`destination`）与 ECDSA/RSA 私钥；
   - **处理**：`build_authn_request` 生成合规 `<samlp:AuthnRequest>` → `encode_redirect_query` 执行 RFC 1951 Raw DEFLATE 压缩、Base64 与 RFC 3986 编码，并按 OASIS §3.4.4.1 精确顺序生成 RSA/ECDSA ASN.1 DER 查询签名；
   - **输出**：可直接跳转 IdP 的签名 URL 查询串，并在对端通过带解压上限（`max_inflated_bytes`）的 `decode_and_verify_redirect_query` 完成验签解包。
2. **场景二：浏览器 / 边缘网关 / 原生服务端零信任 SAML 响应验签**
   - **输入**：IdP `EntityDescriptor` 元数据 XML + HTTP-POST 返回的 Base64 `SAMLResponse` + `ValidationPolicy`（受众、签发者、接收者、`InResponseTo`、时钟偏移、已见断言 ID）；
   - **处理**：`parse_idp_metadata` 提取并校验 X.509 SPKI 公钥与 SHA-256 指纹 → `verify_saml_response` 先通过不透明只读类型 `VerifiedSamlTree` 强制“先全量 XML-DSig 密码学验签、再从已验证规范化字节重解析”，阻断从未验签 DOM 读取身份字段，随后执行全策略与防重放校验；
   - **输出**：结构化 `VerifiedAssertion`（含 `name_id`、多值属性表、双签状态与 `AuditReport`）。
3. **场景三：安全审计与抗 XSW / 注释注入 / XXE 攻击检测**
   - **输入**：任意可疑 SAML XML 报文与可信 IdP 证书；
   - **处理**：`audit_saml_response`（或跨端 JSON API `eval_json_command`）运行形式化 Anti-XSW 1–8 拓扑检测、全局重复 ID 扫描、身份节点注释注入检测与 `<!DOCTYPE>`/`<!ENTITY>` 强制拦截；
   - **输出**：MoonBit API、JSON 序列化与 CLI 三层契约一致的 `AuditReport`（含攻击类型 `FindingKind` 与精确源码字节/行列 `Span`）。

---

## 4. 关键验证证据（实测可复现）

- **4 后端全量测试与构建**：工具链 `moon 0.1.20261126` / `moonc v1.0.0-rc1` 本地及 GitHub Actions 最新 MoonBit 1.0 下，`moon fmt --check`、`moon check --deny-warn`（0 警告）与 `moon test` 在 `wasm-gc`、`wasm`、`js`、`native` 全部 **`23/23` 通过**（20 个单元测试 + 3 个 `README.mbt.md` 文档测试），`wasm-gc`/`native` `--release` 同样 `23/23` 通过；4 后端 `cmd/moonsaml -- demo` 输出逐字节一致。
- **跨生态独立差分预言机（原生二进制 + Node.js JS 双产物 + Go CI）**：
  - Python `lxml 6.2.1` + `signxml 5.6.1` + `cryptography 51.0.1`（OpenSSL）对 `_build/native/release/.../moonsaml.exe` 与 `node _build/js/release/.../moonsaml.js` 双跑 **100% 通过**：`20/20` `lxml` C14N 逐字节匹配 + `2` 条 W3C 规范子集向量、`6` 组 `signxml→MoonSAML` + `5` 组 `MoonSAML→signxml` 双向 XML-DSig + OpenSSL RSA-SHA1 默认拒绝/显式允许、双向 HTTP-Redirect、`10/10` 武器化攻击（XSW 1–8 + Comment Injection + XXE）全部拦截；
  - Go `github.com/russellhaering/goxmldsig` 独立预言机（`scripts/oracle_go/`）在 GitHub Actions `ubuntu-latest` 实跑 **100% 通过**。
- **GitHub Actions CI 与公网 Mooncakes 独立消费验证**：
  - CI 运行 https://github.com/delicious486/moonsaml/actions/runs/51331128076 ：`ubuntu-latest`、`windows-latest` 与 `Independent Differential Oracles (Python + Go)` 全部绿灯通过；
  - `moon publish` 发布 `delicious486/moonsaml@0.1.0`（SHA-256 `104c088a884377e71a2636863ef92b96c5d9abd59791d15f3e7f998ca31a27bb`，40 个分发文件，含 `LICENSE`/`NOTICE`/`THIRD_PARTY_NOTICES.md`）；在任意 `moon.work` 之外的独立临时目录执行 `moon add delicious486/moonsaml@0.1.0`，导入全部 6 个公开子包并在 `wasm-gc`/`wasm`/`js`/`native` 4 后端全部通过测试（`1/1`）。

---

## 5. 开源合规、AI 辅助披露、演示与已知边界

- **合规与卫生**：`LICENSE`（Apache-2.0）、`NOTICE`、`THIRD_PARTY_NOTICES.md` 与 2 个上游依赖声明完整；敏感信息扫描 0 泄漏；`README.mbt.md` 与 `README.md` 逐字节一致。
- **AI 辅助披露与维护责任**：本项目由参赛者 `delicious486` 主导架构设计、标准核验与验收把关，编码、测试与文档撰写过程中使用了 AI 编程助手协作，全部代码、安全边界与测试证据均经实机与外部独立预言机核验，由作者承担后续开源维护责任。
- **三分钟快速演示与核对入口**：
  - 命令行 4 后端体验：`moon run --target wasm-gc cmd/moonsaml -- demo`（可切换 `wasm`/`js`/`native`）；
  - 外部差分预言机复现：`python3 scripts/oracle_verify.py`；
  - 核对文档：`docs/test-evidence/verification-summary.md`、`docs/release.md`、`docs/acceptance-review.md`。
- **v0.1.0 明确不做项与后续计划**：暂不包含 XML Encryption（`xenc:EncryptedAssertion`）、SOAP/Artifact 后端绑定、Single Logout 及 PKIX CA 链/CRL/OCSP 吊销校验（采用 SAML 2.0 标准的 IdP Metadata 证书固定信任模型）；重放缓存按 Sans-IO 边界由宿主维护并传入 `seen_assertion_ids`。后续 v0.2 计划按需扩展 `EncryptedAssertion` 与 SLO 支持。
