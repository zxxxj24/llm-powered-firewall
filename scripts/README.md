# 辅助脚本

本目录用于存放本地开发、验证和运维辅助脚本；核心业务逻辑在 `backend/` 和
`frontend/` 中，不在脚本里实现。

## verify.ps1

在仓库根目录执行：

```powershell
powershell -ExecutionPolicy Bypass -File scripts/verify.ps1
```

它会：

1. 使用 `.venv`（存在时）或系统 Python 运行后端 pytest；
2. 在 `frontend/` 执行 `npm run build`。

注意：该脚本只做本地验证，不生成任何测试数据。
