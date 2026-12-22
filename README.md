# cosmo-opa-poc

基于 **WunderGraph Cosmo Router Go Extension + Open Policy Agent (Rego v1)** 的规则化认证/授权技术验证项目。

## 环境要求

- Go `1.26.0+`（或支持 `GOTOOLCHAIN=auto` 自动下载）

## 目录结构

```text
.
├── cmd/router/main.go             # 自定义 Cosmo Router 入口（注册 opaAuth 模块）
├── configs/config.yaml            # 示例 YAML 配置
├── pkg/opaauth/                   # Cosmo Router Go 扩展模块核心实现
│   ├── module.go                  # 全部 6 个模块生命周期钩子
│   ├── config.go                  # 配置结构体与校验
│   ├── authn.go                   # JWT(HS256/RS256)/API Key/mTLS 身份提取
│   ├── graphql_extract.go         # GraphQL AST 提取（别名/Fragment/变量/Schema 指令）
│   ├── engine.go                  # PolicyInput/Decision/Obligations 定义
│   ├── engine_embedded.go         # OPA Go SDK v1 嵌入式引擎 + 原子热更新回滚
│   ├── engine_remote.go           # 远程 OPA REST 客户端 + 超时 + 熔断器
│   ├── cache.go                   # 有界 TTL 决策缓存（Policy Epoch 失效）
│   ├── metrics.go                 # OTel/Prometheus 指标与脱敏审计日志
│   ├── response.go                # GraphQL 错误响应与 HMAC-SHA256 签名头
│   ├── redact.go                  # FieldValueRenderer 脱敏 + OnOriginResponse 属主级脱敏
│   ├── prune.go                   # 预规划跨子图 GraphQL AST 字段裁剪
│   └── opaauth_test.go            # 模块单元测试（16 用例）
├── pkg/subgraphs/server.go        # 3 个本地联邦 GraphQL 子图（users/orders/admin）
├── policies/
│   ├── authz.rego                 # Rego v1 主策略
│   ├── authz_test.rego            # Rego v1 单元测试（12 用例）
│   └── data.json                  # 角色继承、API Key、吊销 JTI、字段与属主规则数据
├── test/
│   ├── e2e_test.go                # 嵌入模式 / 远程模式 / 熔断降级 E2E 测试（19 用例）
│   ├── partial_field_authz_test.go# 部分字段授权与“只看本人信息” E2E 测试（4 用例）
│   ├── prune_test.go              # 跨子图 AST 字段裁剪 E2E 测试（6 用例）
│   ├── rego_policy_test.go        # OPA Rego v1 策略 Go 测试驱动
│   └── bench_test.go              # 性能基准测试（5 项）
└── REPORT.md                      # 完整技术验证报告
```

## 快速运行

```bash
# 1. 下载依赖（如需）
go mod download

# 2. 编译自定义 Cosmo Router 二进制
go build -o cosmo-router-opa ./cmd/router

# 3. 运行 pkg/opaauth 单元测试（含竞态检测）
go test -v -race ./pkg/opaauth/...

# 4. 运行全部 Rego 单测与端到端集成测试（57 个用例）
go test -v ./test/...

# 5. 运行性能基准测试
go test -run=^$ -bench=. -benchmem -benchtime=1s ./test/...
```
