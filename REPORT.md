# 基于 Cosmo Router Extension + Go + OPA 的规则化认证/授权技术验证报告

> **验证结论：可行（推荐用于生产级 GraphQL 联邦网关）**  
> 本 PoC 基于真实 **WunderGraph Cosmo Router**（`go 1.26.0`, commit `5c7672b7d856`）与 **OPA Go SDK v1**（`v1.23.3`），完整实现了覆盖认证（AuthN）、细粒度授权（AuthZ）、**部分字段授权与属主级脱敏**、**预规划跨子图 AST 字段裁剪**、多租户隔离、联邦子图防护、热更新回滚、熔断降级、决策缓存、审计日志与可观测性的 Go 自定义扩展模块（`opaAuth`），并在 **3 个真实联邦 HTTP GraphQL 子图**（`users`、`orders`、`admin`）上完成了 **57/57 测试用例通过** 与 **5 项性能基准测试**。

---

## 1. 验证环境与技术栈

| 组件 | 版本 / 规格 |
| :--- | :--- |
| Go Toolchain | `go1.26.0 linux/amd64` |
| Cosmo Router | `github.com/wundergraph/cosmo/router@v0.0.0-20261221155502-5c7672b7d856` |
| Open Policy Agent | `github.com/open-policy-agent/opa v1.23.3`（Rego v1 语法） |
| JWT / GraphQL AST | `github.com/golang-jwt/jwt/v5 v5.4.0`、`github.com/vektah/gqlparser/v2` |
| 压测环境 | `linux/amd64`, 4 vCPU, `Intel(R) Xeon(R) CPU @ 2.00GHz` |
| 自定义 Router 产物 | `/tmp/cosmo-router-opa`（**113 MB**） |
| 项目目录 | [cosmo-opa-poc](file:///home/antigravity/cosmo-opa-poc) |

---

## 2. 扩展架构与请求生命周期

```mermaid
flowchart TD
    C["Client Request (GraphQL / Health)"] --> R1["RouterOnRequest<br/>1. 跳过 /health/*, /metrics<br/>2. 剥离伪造 X-Auth-*/X-OPA-* 头<br/>3. 无损预览原始 JSON Body (<=2MiB)"]
    R1 --> R2["Cosmo 内置解析 / 校验 / 规范化 / 复杂度 / 规划"]
    R2 --> R3["Middleware (opaAuth)<br/>1. 解析 ExecutionConfig.Schema() 指令(指针缓存)<br/>2. 基于原始 Body 提取规范字段名/Fragment/变量<br/>3. 提取 Auth (Router JWKS / Bearer JWT / API Key / mTLS)<br/>4. 构建 PolicyInput (含复杂度/QueryPlan/IP/Headers)"]
    R3 --> Cache{"Decision Cache<br/>(TTL + Policy Epoch)"}
    Cache -- 命中 --> Enforce
    Cache -- 未命中 --> Eng{"OPA PolicyEngine"}
    Eng -- Embedded --> Emb["PreparedEvalQuery<br/>(atomic.Pointer 原子热更新)"]
    Eng -- Remote --> Rem["OPA HTTP API /v1/data/...<br/>(连接池 + 超时 + 熔断器)"]
    Emb --> Enforce["执行决策 & 义务<br/>- 拒绝: core.WriteResponseError (401/403/503)<br/>- 放行: SetAuthenticationScopes() 喂给 @requiresScopes<br/>- 写入已验签 X-Auth-*/X-OPA-Signature<br/>- 审计日志 + OTel Prometheus/OTLP 指标"]
    Rem --> Enforce
    Enforce --> Pre["OnOriginRequest (子图级并发钩子)<br/>1. 注入 HMAC 签名身份头<br/>2. 二次执行 pre_origin 子图策略<br/>3. 拒绝时直接短路, 零子图请求"]
    Pre --> SG["Federated Subgraphs<br/>(users / orders / admin)"]
    SG --> Post["OnOriginResponse<br/>审计高敏/CRITICAL 子图响应"]
```

### 核心代码结构

| 文件 | 职责 |
| :--- | :--- |
| [module.go](file:///home/antigravity/cosmo-opa-poc/pkg/opaauth/module.go) | 实现 Cosmo Router 全部 6 个扩展接口（`Provisioner`/`Cleaner`/`RouterOnRequestHandler`/`RouterMiddlewareHandler`/`EnginePreOriginHandler`/`EnginePostOriginHandler`） |
| [config.go](file:///home/antigravity/cosmo-opa-poc/pkg/opaauth/config.go) | `mapstructure` YAML 配置解析、默认值与参数校验 |
| [authn.go](file:///home/antigravity/cosmo-opa-poc/pkg/opaauth/authn.go) | 多源认证（Router 内置 Auth、HS256/RS256 JWT、防 `alg=none`/密钥混淆、API Key、mTLS 代理头信任开关、XFF IP 提取） |
| [graphql_extract.go](file:///home/antigravity/cosmo-opa-poc/pkg/opaauth/graphql_extract.go) | GraphQL AST 解析：规范字段名（防别名绕过）、命名/内联 Fragment 展开（防环）、变量与默认值求值、多操作歧义识别、`ExecutionConfig` 自定义指令索引 |
| [engine_embedded.go](file:///home/antigravity/cosmo-opa-poc/pkg/opaauth/engine_embedded.go) | OPA Go SDK v1 嵌入式引擎、`PreparedEvalQuery`、原子热更新与语法错误回滚（保留 Last-Known-Good） |
| [engine_remote.go](file:///home/antigravity/cosmo-opa-poc/pkg/opaauth/engine_remote.go) | 远程 OPA REST 客户端（Keep-Alive 连接池、超时、熔断器与自动恢复） |
| [cache.go](file:///home/antigravity/cosmo-opa-poc/pkg/opaauth/cache.go) | 线程安全有界 TTL 决策缓存，按分钟分桶时间窗口，策略 Epoch 变更即时失效 |
| [metrics.go](file:///home/antigravity/cosmo-opa-poc/pkg/opaauth/metrics.go) | 低基数 OTel/Prometheus/OTLP 指标与脱敏结构化 Zap 审计日志 |
| [response.go](file:///home/antigravity/cosmo-opa-poc/pkg/opaauth/response.go) | GraphQL 规范错误返回、可信头注入、`HMAC-SHA256` 签名、`OnOriginRequest` 短路响应 |
| [redact.go](file:///home/antigravity/cosmo-opa-poc/pkg/opaauth/redact.go) | `resolve.FieldValueRenderer` 无条件部分字段脱敏/置空 + `OnOriginResponse` 逐对象属主级脱敏（支持列表与联邦 `_entities`） |
| [prune.go](file:///home/antigravity/cosmo-opa-poc/pkg/opaauth/prune.go) | 预规划跨子图 GraphQL AST 字段裁剪（支持别名/Fragment、自底向上空分支剪枝、无用 Fragment/变量清理） |
| [authz.rego](file:///home/antigravity/cosmo-opa-poc/policies/authz.rego) & [data.json](file:///home/antigravity/cosmo-opa-poc/policies/data.json) | Rego v1 策略（默认拒绝、角色继承、RBAC/ABAC、多租户、时间窗、CIDR、字段/参数规则、属主级脱敏、`prune_fields`、子图隔离） |
| [server.go](file:///home/antigravity/cosmo-opa-poc/pkg/subgraphs/server.go) | 3 个真实联邦 HTTP GraphQL 子图（含多用户 `u-100`/`u-200`、`_entities` 关联、`Order.secretNote` 与 `@requiresScopes`） |
| [partial_field_authz_test.go](file:///home/antigravity/cosmo-opa-poc/test/partial_field_authz_test.go) | 部分字段授权与“仅看本人敏感信息”端到端集成测试 |
| [prune_test.go](file:///home/antigravity/cosmo-opa-poc/test/prune_test.go) | 跨子图 AST 字段裁剪与空分支子图请求消除端到端测试 |
| [main.go](file:///home/antigravity/cosmo-opa-poc/cmd/router/main.go) & [config.yaml](file:///home/antigravity/cosmo-opa-poc/configs/config.yaml) | 可编译运行的自定义 Cosmo Router 入口与示例配置 |

---

## 3. 验证覆盖矩阵与实测结果（57/57 通过）

### A. 认证（AuthN）与安全防护
| 测试维度 | 覆盖场景 | 结果 |
| :--- | :--- | :--- |
| 匿名/公共放行 | `/health/live` 跳过 OPA；`@public` 查询匿名访问 200 并返回 `X-OPA-Decision-ID` | PASS |
| 默认拒绝 | 未认证访问受保护 `Query.order` 返回 `401 UNAUTHENTICATED`，零子图调用 | PASS |
| JWT 签名与攻击防御 | HS256 / RS256 正常验签；`alg=none` 拒绝；HS256 用 RSA 公钥密钥混淆攻击拒绝 | PASS |
| JWT 生命周期 | 过期（`exp`）、未生效（`nbf`）、错误 `iss`/`aud`、吊销（`jti` -> `TOKEN_REVOKED`）、禁用账号拒绝 | PASS |
| 禁止错误降级 | `@public` 字段携带非法 JWT 仍返回 `401`（不静默降级为匿名） | PASS |
| API Key 认证 | 有效 Key 放行；来源 IP 不符 `403`；操作名超范围 `403`；过期/吊销 `401` | PASS |
| mTLS 代理头认证 | `trust_proxy_mtls=false` 时忽略；`Verify != SUCCESS` 返回 `401`；按服务 DN 控制可访问子图 | PASS |
| 防头伪造 & 可信传递 | 伪造 `X-Auth-User`/`X-Auth-Roles`/`X-OPA-Signature` 被剥离；子图收到有效 `HMAC-SHA256` 签名 | PASS |

### B. 基于规则的授权（AuthZ）与 GraphQL 感知
| 测试维度 | 覆盖场景 | 结果 |
| :--- | :--- | :--- |
| RBAC 与角色继承 | `super_admin > admin > manager > editor > viewer > guest` 递归权限与 Scope 推导 | PASS |
| 原生 `@requiresScopes` 联动 | OPA 返回 `obligations.scopes` -> `ctx.SetAuthenticationScopes` 驱动 `Order.paymentCardLast4`（`read:billing`）与 `Query.adminAuditLogs`（`read:audit`） | PASS |
| 联邦跨子图关联 | `order { id item user { id name email } }` 真实触发 `orders` + `users` `_entities` 关联查询 | PASS |
| 防别名绕过 | `harmless: adminAuditLogs` 提取真实字段名 `Query.adminAuditLogs`，拒绝 `403` | PASS |
| 防 Fragment 绕过 | 命名 Fragment（`...Secret`）与内联 Fragment（`... on User { ssn }`）均提取到 `User.ssn` 并拒绝 | PASS |
| 变量参数 ABAC | `refundOrder(amount: $amt)`：`manager` 退 5000 放行，退 25000 拒绝 `403`；`finance_director`+MFA 退 25000 放行 | PASS |
| 多租户隔离 | 请求头 `X-Tenant-Id` 不匹配或参数 `tenantId` 跨租户返回 `403 TENANT_ISOLATION_VIOLATION`；`super_admin` 越权并打 `cross_tenant_override` 审计标记 | PASS |
| ABAC 上下文规则 | 封禁国家（`XX`）、高风险分无 MFA 拒绝、管理接口 CIDR 白名单、工作时间窗（08:00–20:00 UTC） | PASS |
| Schema 指令联动 | 直接解析 `ExecutionConfig.Schema()` 中的 `@requiresRole`、`@requiresMFA`、`@internalOnly`、`@public` | PASS |
| 内省与多操作防护 | 生产环境 `viewer` 禁 `__schema`，`admin` 放行；无 `operationName` 的多操作歧义文档拒绝 | PASS |
| 复杂度限流联动 | 读取 Cosmo `complexity_limits`（`measure` 模式），超过 80 字段返回 `403 COMPLEXITY_EXCEEDED` | PASS |
| 子图级短路隔离 | `readonly-cron` 访问 `admin` 子图被拦截，`admin` 子图实际收到 **0** HTTP 请求 | PASS |

### C. 部分字段授权与“仅允许查看本人敏感信息”
> **Cosmo Router 源码核查**：`core` **未暴露** `WithAuthorizer(...)` 以替换内置 `CosmoAuthorizer`；`ctx.SetCustomFieldValueRenderer` 仅提供单字段信息（**不含**同级 `id`/`ownerId`）。因此完整方案按场景组合 3 种机制：

| 模式 | 实现位置 | 验证场景 | 结果 |
| :--- | :--- | :--- | :--- |
| 1. 参数级属主校验（预检） | `Middleware` + OPA | `user(id: $id) { ssn phone }`：Alice（`u-100`）查自己 `200` 全量可见；查 Bob（`u-200`）直接 `403` 且 `users` 子图收到 **0** 请求 | PASS |
| 2. 无条件部分字段脱敏/置空 | `ctx.SetCustomFieldValueRenderer` | `order { id item secretNote }`：`viewer` 返回 `200`（`id`/`item` 保留，`secretNote: null`）；`finance_director` 完整可见 | PASS |
| 3. 响应对象级属主脱敏（列表 & 联邦） | `OnOriginResponse` + OPA (`stage: "post_origin"`) | `users` 列表与 `orders { user { id name email phone ssn } }`（`_entities` 关联）均返回 `200`：Alice 本人全量可见；Bob 的 `ssn`/`phone` 为 `null`、`email` 为 `"***REDACTED***"`；`admin` 无 MFA 可看 Bob `email`/`phone` 但 `ssn: null`；`admin+MFA` 全量可见 | PASS |

### D. 预规划跨子图 GraphQL AST 字段裁剪（`enable_field_pruning: true`）
在 `RouterOnRequest` 阶段调用 OPA（`stage: "prune"`），在 Cosmo Router **校验、规划与发子图请求之前**重写 GraphQL AST：

| 测试场景 | 实测行为与子图抓包证明 | 结果 |
| :--- | :--- | :--- |
| 跨子图局部字段裁剪 | `order { id item paymentCardLast4 secretNote user { id name ssn } }`：`200` 无报错；响应键完全省略（**未触发 `@requiresScopes` 报错**）；`orders` 子图请求不含 `paymentCardLast4`/`secretNote`，`users` `_entities` 请求不含 `ssn` | PASS |
| 空分支剪枝消除跨子图请求 | `order { id item user { ssn phone } }`：`ssn`/`phone` 裁剪后 `user {}` 为空被自底向上一并剪掉；`users` 子图实际收到 **0** HTTP 请求 | PASS |
| 多根字段跳过未授权子图 | `orders { id item } adminAuditLogs`：`adminAuditLogs` 被裁剪；`admin` 子图实际收到 **0** HTTP 请求 | PASS |
| 别名 / 命名与内联 Fragment | `cardAlias: paymentCardLast4`、`...UserSecrets { hiddenSsn: ssn }`、`... on User { mob: phone }` 全部精准裁剪，保留 `User.name` 与所需变量 | PASS |
| 全部字段被剪空 | `adminAuditLogs internalMetrics` 返回 `403 ALL_FIELDS_PRUNED`，**0** 子图请求 | PASS |
| 本人查询与高权角色不裁剪 | Alice 查本人 `user(id: "u-100") { ssn phone }`、`admin+MFA`、`super_admin+MFA`（含 `paymentCardLast4`）均不被裁剪（`X-OPA-Pruned-Fields` 为空） | PASS |

| 对比维度 | AST 字段裁剪（`RouterOnRequest`） | `FieldValueRenderer` 脱敏 | `OnOriginResponse` 属主脱敏 |
| :--- | :--- | :--- | :--- |
| 子图是否收到无权字段 | **否（彻底阻断 + 可消除整次子图 HTTP）** | 是（返回时替换） | 是（返回时替换） |
| 是否支持“只看自己的行” | 仅参数级（如 `user(id: $self)`） | 否（无同级 `id`） | **是（逐对象 `resource.id == sub`）** |
| 响应 JSON 结构 | 字段键直接**省略**（客户端需按可选处理） | 字段保留，值为 `null`/掩码 | 字段保留，值为 `null`/掩码 |
| 持久化查询（APQ/PQ） | 不适用（`RouterOnRequest` 时只有哈希） | **适用** | **适用** |
| 联邦 `@key`/`@requires` 风险 | **需保护依赖键不被误剪** | 无 | 无 |

### E. 运维韧性与并发安全
| 测试维度 | 覆盖场景 | 结果 |
| :--- | :--- | :--- |
| 原子热更新 & 回滚 | v1 -> 写入非法 Rego 语法（reload 失败且持续服务 v1）-> 写入 v2（原子切换并递增 Epoch） | PASS |
| 缓存失效 | TTL 过期自动淘汰；策略 Epoch 变更即时失效 | PASS |
| 远程 OPA 熔断器 | 连续 2 次 HTTP 500 触发熔断（抑制第 3 次网络请求），冷却后自动探测恢复 | PASS |
| Fail-Closed / Fail-Open | 远程 OPA 故障时：`closed` 返回 `503 POLICY_ENGINE_ERROR`；`open` 降级放行并记 `CRITICAL` 审计 | PASS |
| Dry-Run 灰度模式 | 正常执行 OPA 评估并返回 `X-OPA-Decision-ID`，但不拦截业务请求 | PASS |
| SingleFlight 去重隔离 | 开启 `EnableSingleFlight: true` 后 20 并发 `tenant-a`/`tenant-b` 同查询零串租户泄露 | PASS |
| 竞态检测（`-race`） | `pkg/opaauth` 全量单元测试在 `-race` 下 **0 数据竞态** | PASS |

> **测试统计**：`TestRegoPolicies` **12/12 PASS**、`pkg/opaauth` **16/16 PASS（`-race`）**、`TestE2E_ComprehensiveEmbedded` **16/16 PASS**、`TestE2E_RemoteOPAFailClosedFailOpenAndDryRun` **3/3 PASS**、`TestE2E_PartialFieldAndOwnershipAuthorization` **4/4 PASS**、`TestE2E_CrossSubgraphFieldPruning` **6/6 PASS**。

---

## 4. 性能基准测试结果

执行命令：`go test -run=^$ -bench=. -benchmem -benchtime=1s ./test/...`（4 vCPU Xeon @ 2.00GHz）

| Benchmark | 耗时 (`ns/op`) | 吞吐估算 | 内存分配 (`B/op`) | 分配次数 (`allocs/op`) | 相对缓存命中倍数 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `BenchmarkOPA_DecisionCache_Hit-4` | **13,582 ns** (~13.6 µs) | ~73,600 ops/s | 2,273 B | 27 | 1.0× |
| `BenchmarkGraphQLASTExtract-4` | **18,008 ns** (~18.0 µs) | ~55,500 ops/s | 4,848 B | 76 | 1.3× |
| `BenchmarkOPA_Embedded_Parallel-4` | **371,394 ns** (~0.37 ms) | ~2,693 ops/s (4C) | 77,651 B | 1,646 | 27.3× |
| `BenchmarkOPA_Embedded_Direct-4` | **968,611 ns** (~0.97 ms) | ~1,032 ops/s (1C) | 77,644 B | 1,646 | 71.3× |
| `BenchmarkOPA_RemoteHTTP_KeepAlive-4` | **1,544,781 ns** (~1.54 ms) | ~647 ops/s (1C, loopback) | 95,804 B | 1,875 | 113.7× |

> [!TIP]
> **性能优化空间**：当前 PoC 为代码清晰度，在 `EmbeddedEngine.Evaluate` 中使用结构体经 JSON 编解码往返与 `rego.EvalInput`。生产优化可通过 `rego.EvalParsedInput` + 直接读取 `map[string]any` 减少序列化开销，并开启 **Decision Cache** 将热点请求鉴权延迟压至 **~14 µs** 级别；若需在远程模式使用，建议搭配本地缓存以屏蔽跨机网络 RTT。

---

## 5. 实测发现的关键工程陷阱（避坑指南）

以下问题均为本次实测运行真实 Cosmo Router 主干代码时直接复现并验证解决的发现：

1. **`ctx.SetForceSha256Compute()` 空指针 Panic（Cosmo 上游缺陷）**  
   按官方文档在 `RouterOnRequest` 调用 `ctx.SetForceSha256Compute()` 时，若启动配置未开启 SHA-256 缓存，`core/operation_processor.go:486` 会因 `o.cache.operationHashCache == nil` 触发 `SIGSEGV`。  
   *规避方案*：不在 `RouterOnRequest` 调用该方法，而是在 `Middleware` 当 `op.Sha256Hash() == ""` 时自行用 `crypto/sha256` 计算。
2. **`ctx.SetAuthenticationScopes()` 上下文指针替换陷阱**  
   `core/context.go:608` 会重建 `c.request = c.request.WithContext(...)`。若后续仍向 `next.ServeHTTP` 传递提前缓存的局部变量 `req` 而非 `ctx.Request()`，`CosmoAuthorizer` 会读取到空认证上下文并报错 `Reason: not authenticated`。  
   *规避方案*：始终调用 `next.ServeHTTP(ctx.ResponseWriter(), ctx.Request())`。
3. **操作规范化导致变量名重映射绕过风险（高危安全隐患）**  
   `Middleware` 阶段的 `ctx.Operation().Content()` 已执行 `NormalizeOperation`（重命名变量如 `$amt -> $a` 并剥离多操作文档中未选中操作）。直接解析规范化文档配合原始变量会**漏检**基于变量的 ABAC 规则（如大额退款拦截在 PoC 初次运行中即被绕过！）。  
   *规避方案*：在 `RouterOnRequest` 无损读取并还原 `req.Body`（限制 2 MiB，超限使用 `io.MultiReader` 透传完整流），优先基于原始文档与变量进行策略评估。
4. **`init()` 全局注册与 `WithCustomModules` 双重执行**  
   库包内 `init()` 调用 `core.RegisterModule` 且调用方再传 `core.WithCustomModules(mod)` 时，同一请求会触发两次模块钩子。  
   *规避方案*：仅在 `cmd/router/main.go` 中调用 `core.RegisterModule`。
5. **Cosmo ≥ 0.278.0 请求去重（SingleFlight）隔离**  
   影响请求身份的头（`X-Auth-User`/`X-Auth-Tenant`/`X-Auth-Roles`）必须在 `Middleware` 阶段写入，切勿仅在 `OnOriginRequest` 写入，否则多租户并发请求可能命中同一去重缓存键导致串租户。
6. **上游 `UsageTracker` 关停竞态提示**  
   对完整 Router 执行 `-race` 压测时，`github.com/wundergraph/cosmo/router/internal/track.(*UsageTracker)` 在 `Shutdown()` 与 `TrackUptime()` 之间存在上游竞态警告（不影响 `pkg/opaauth` 本身 0 竞态）。
7. **自定义指令暴露前提**  
   在真实联邦组合场景下，子图自定义指令（如 `@requiresRole`）必须通过 `@link` + `@composeDirective` 才能保留在 Router `ExecutionConfig.Schema()` 中供模块读取。

---

## 6. Embedded vs Remote 模式选型与生产建议

| 维度 | Embedded 模式（OPA Go SDK v1） | Remote 模式（OPA Sidecar / Server） |
| :--- | :--- | :--- |
| 延迟（无缓存） | **0.97 ms (1C) / 0.37 ms (4C)** | 1.54 ms+（未含跨网络 RTT） |
| 故障域 | 与 Router 同进程（无额外网络依赖） | 独立进程/服务（需超时、熔断与 Fail-Closed） |
| 策略分发 | 文件轮询 / 自建 Bundle 拉取 + 原子切换 | 原生 OPA Bundle API / 统一决策日志平台 |
| 多语言复用 | 仅限 Go 服务 | 可跨 Java/Node/Python/Envoy 共享同一 OPA |
| 二进制体积 | 增大（本示例整包 113 MB） | Router 更轻量 |

### 落地建议
1. **默认推荐 `Embedded` + `DecisionCache` + `FailClosed`**：兼顾微秒级热点延迟、强一致性与高可用；策略通过 GitOps 构建签名 Bundle 并定期拉取热更新（保留 Last-Known-Good）。
2. **上线路径**：先开启 `dry_run: true` 配合结构化审计日志与 Prometheus 指标观测误拦率，验证无误后切至强制拦截（并按租户/操作逐步收紧默认拒绝）。
3. **身份验签**：生产环境建议优先复用 Cosmo Router 内置 **JWKS** 认证（`ctx.Authentication()`），将本扩展聚焦于多源回退（API Key / mTLS）与复杂规则化授权。
4. **子图纵深防御**：子图侧校验 `X-OPA-Signature`（或启用 mTLS），防止内网流量绕过 Router 直连子图。

---

## 7. 复现命令

```bash
cd /home/antigravity/cosmo-opa-poc

# 1. 编译自定义 Cosmo Router 二进制
go build -o /tmp/cosmo-router-opa ./cmd/router

# 2. 运行 pkg/opaauth 单元测试（含竞态检测）
go test -v -race ./pkg/opaauth/...

# 3. 运行 Rego v1 策略单元测试与完整 E2E 集成测试
go test -v ./test/...

# 4. 运行性能基准测试
go test -run=^$ -bench=. -benchmem -benchtime=1s ./test/...
```
