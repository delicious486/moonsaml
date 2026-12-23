# MoonSAML 立项调研与工程设计方案 (`project-proposal.md`)

- **项目名称**：`MoonSAML`
- **模块标识**：`delicious486/moonsaml`（公开仓库：`https://github.com/delicious486/moonsaml`）
- **项目类型**：基于公开开放标准的纯 MoonBit 原创实现 + 社区底层包组合复用（零 FFI，跨 `wasm-gc` / `wasm` / `js` / `native` 四后端全通）
- **开源许可**：`Apache-2.0`（见 [LICENSE](LICENSE)、[NOTICE](NOTICE)、[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）
- **双向查重日期**：`2026-12-23`

---

## 1. 用户痛点与双向查重依据

### 1.1 解决的真实工程痛点
企业级单点登录（Okta、Microsoft Entra ID、Keycloak、ADFS、Shibboleth、AWS IAM Identity Center）与政企 XML 签章体系强依赖 **OASIS SAML 2.0** 及底层的 **W3C Exclusive XML Canonicalization（Exc-C14N，RFC 3741）**、**W3C XML-DSig 1.1**。传统实现大多绑定 C 库 `libxml2`/`xmlsec1`，不仅难以跨 Windows/macOS/Linux 与浏览器 WASM/JS 统一部署，且在 SAML 验签环节历史上频发 **XML 签名包装（XSW 1–8）** 与 **注释注入（Comment Injection）** 等高危身份伪造漏洞。

`MoonSAML` 采用 **纯用户态 Sans-IO 架构**：不依赖任何操作系统原生库、网络 Socket 或内核驱动，直接复用社区成熟 `Apache-2.0` 底层加密与压缩包（`moonbitstack/mooncrypt@0.5.5`、`gaato/deflate@0.4.1`），把核心研发全部集中在 MoonBit 生态零重合的高价值协议与安全验证层，在服务端、桌面 CLI、边缘节点与浏览器 WASM/JS 环境中输出完全一致的验证与审计结果。

### 1.2 双向查重核验结论（`2026-12-23`）
1. **Mooncakes 全量注册表索引**：执行 `moon update` 后扫描 `$MOON_HOME/registry/index/user/**/*.index` 全部 **4,704** 个索引（**4,546** 个活跃未撤回模块），并运行 `moon search saml` / `xmldsig` / `c14n`，命中数均为 **0**。
2. **GitHub 仓库检索**：查询 `saml language:MoonBit`、`saml2 moonbit`、`saml moonbit`、`xmldsig language:MoonBit`、`c14n language:MoonBit`，命中数均为 **0**。
3. **底层能力组合复用**：社区已有 `gaato/deflate@0.4.1`（RFC 1951 Raw DEFLATE）与 `moonbitstack/mooncrypt@0.5.5`（SHA-2、RSA PKCS#1 v1.5、ECDSA P-256/P-384、ASN.1 DER/PEM），经四后端编译探针核验通过，直接在 `moon.mod` 中声明复用，不重复造加密与压缩轮子。

---

## 2. 目标能力—实现范围—验收方式

| 目标能力 | 规范 / 对照依据 | 本次实现范围与明确排除项 | 独立验收方式 |
|---|---|---|---|
| **安全 XML DOM (`xml/`)** | XML 1.0 + Namespaces in XML 1.0 | 命名空间感知 DOM、字节级源码 `Span`、严格拒收 `<!DOCTYPE>`/`<!ENTITY>`（XXE 防护）、保留注释、全局 `ID` 索引与重复 `ID` 冲突检测；**排除** DTD 展开与外部实体解析 | 单元测试 + XXE/恶意嵌套/重复 ID 负向边界测试 |
| **W3C C14N / Exc-C14N (`c14n/`)** | W3C Canonical XML 1.0/1.1 & Exclusive C14N 1.0 (RFC 3741) | Inclusive & Exclusive 规范化、`InclusiveNamespaces PrefixList`、可见命名空间裁剪、属性规范排序、换行与实体转义、注释开关、子树规范化 | W3C 标准向量 + Python `lxml` (`method="c14n"`, `exclusive=True/False`) 逐字节零误差对拍 |
| **W3C XML-DSig (`xmldsig/`)** | W3C XML-DSig 1.1 & RFC 5280 X.509 SPKI | `Enveloped Signature` + `Exc-C14N`/`C14N` 变换、`Reference` URI/ID 解析、`SHA-256`/`384`/`512` 摘要、`RSA-SHA256`/`384`/`512` 与 `ECDSA-SHA256`/`384` 签发与验证、DER/PEM X.509 公钥提取；**排除**外部 HTTP `Reference` 拉取与默认 `SHA-1` | Python `signxml` 双向交叉签验 + Go `goxmldsig` CI 对拍 |
| **Anti-XSW 形式化防护 (`security/`)** | Somorovsky XSW 1–8 攻击模型 | 类型级 `VerifiedSubtree` 隔离（下游只能从验签通过的规范化子树读取属性）、阻断 XSW 1–8 拓扑、重复 `ID`、注释注入截断 `NameID`、算法降级，输出带 `Span` 的结构化 `AuditReport`（API / JSON / CLI 三层一致） | 完整 XSW 1–8 攻击向量 + 注释注入 + 合法双签正例端到端对抗回归 |
| **OASIS SAML 2.0 (`saml/`)** | OASIS SAML 2.0 Core / Bindings / Metadata | `IdP`/`SP` `EntityDescriptor` 元数据编解码、`AuthnRequest`、`HTTP-Redirect`（Raw DEFLATE + Base64 + Query-String 签名）、`HTTP-POST`、`Response`/`Assertion` 策略校验（`Issuer`/`Audience`/`Recipient`/`InResponseTo`/时钟偏移/防重放回调）；**排除** Artifact 回连、SOAP ECP 与 `EncryptedAssertion` | Python `signxml`/`cryptography` + Go `crewjam/saml` 全流程对拍 + 时钟/受众/重放边界测试 |
| **跨后端 CLI 与四后端集成 (`cmd/moonsaml/`, 根门面)** | 纯 Sans-IO 四后端一致 | `demo`、`c14n`、`verify-dsig`、`verify-saml`、`audit-xsw`、`parse-metadata`、`build-authn-request`、`oracle-eval` | 四后端单元测试 + README 文档测试 + Node.js JS/WASM 跨端实跑 + 本地 zip 归档独立消费 |

---

## 3. 实施里程碑

1. **阶段 0**：工程初始化、社区底层包四后端探针、许可文件与方案落盘；
2. **阶段 1**：`xml/` 安全命名空间 DOM + `c14n/` Inclusive/Exclusive 规范化 + `lxml` 逐字节对拍；
3. **阶段 2**：`xmldsig/` 签发与验签（X.509/RSA/ECDSA）+ `signxml` 双向交叉验证；
4. **阶段 3**：`security/` Anti-XSW 1–8 类型级隔离引擎与对抗性测试套件；
5. **阶段 4**：`saml/` Core / HTTP-Redirect / HTTP-POST / EntityDescriptor 元数据与全策略验证；
6. **阶段 5**：根门面、`cmd/moonsaml` 跨后端 CLI、JS/WASM 浏览器运行时实测与 Python/Go 双 Oracle；
7. **阶段 6**：`README.mbt.md`/`README.md` 同步、CI 工作流、本地归档消费验证、敏感信息扫描与交付复核报告。
