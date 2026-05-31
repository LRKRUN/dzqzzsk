---
name: feedback-no-c-drive-writes
description: 除非绝对必要，否则一律不准写入C盘。所有文件优先写入E盘
metadata: 
  node_type: memory
  type: feedback
  originSessionId: 4b73bee2-91aa-4e24-b63a-30cba9550b28
---

# 禁止写入C盘

**规则：** 所有文件（知识库、记忆、输出、中间产物等）一律写入 E 盘，除非该文件必须位于 C 盘才能正常工作（如 `.claude` 配置目录、系统级配置等）。

**Why:** 用户明确要求。C 盘空间或组织偏好。

**How to apply:**
- 新建文件默认写到 `E:\ClaudeCode+deepseek快速部署\部署\` 对应子目录
- memory 文件写入后，必须同步删除 C 盘 `C:\Users\koyr\.claude\projects\...\memory\` 下的副本
- 只有 `.claude\settings.json`、`MEMORY.md` 索引文件等 Claude Code 强制要求 C 盘路径的才写 C 盘
- 不确定时问用户
