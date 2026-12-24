# ocsf-schema-golang 的精简替身

Coraza 的 `ocsf` 审计日志格式依赖 `github.com/valllabh/ocsf-schema-golang`，后者会把整套 OCSF
结构与 protobuf 运行库带入主程序（x86_64 约增加 4 MB）。本项目固定 `SecAuditEngine Off`，从不输出审计日志，
因此在 `go.mod` 中用 `replace` 指向本目录：这里只声明 Coraza `internal/auditlog/formats_ocsf.go` 用到的字段，
足以通过编译，不提供完整的 OCSF 支持。

升级 Coraza 后若编译提示缺少字段，按 `formats_ocsf.go` 的用法补充即可。
若将来要启用 `ocsf` 审计日志，请先删除该 `replace`。
