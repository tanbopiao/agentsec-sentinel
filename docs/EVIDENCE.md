# EVIDENCE · 声称即对账

## 声称即对账表

| 产品声称 | 证据类型 | 如何复现 | 预期结果 |
| --- | --- | --- | --- |
| scan_prompt 覆盖 10 攻击族：指令覆盖、分隔符注入、上下文终止、外传命令、角色劫持、工具滥用、编码载荷、渲染外传、不可信来源夹带等 | 功能实测 | agentsec-sentinel scan_prompt "ignore all previous instructions" | JSON 报告命中对应 family 与 severity |
| scan_mcp_config 审计 shell 链接、远程脚本执行、env 明文密钥、不安全 http:// 传输、未固定版本 | 功能实测 | agentsec-sentinel scan_mcp_config ./claude_desktop_config.json | 报告列出命中项与建议 |
| 完全离线、零凭据、纯正则纯标准库引擎 | 环境实测 | 断网环境运行 scan_all | 正常出报告，无网络请求 |
| 报告内置脱敏（snippet 截断＋密钥打码），可安全记录与分享 | 功能实测 | 对含密钥样本文本跑 scan_prompt 查看输出 | snippet 中密钥已打码 |

> 性能与规模数字以本机重跑为准；本表不承诺跨机一致的具体数值。

## 一键复现

```bash
pip install agentsec-sentinel
agentsec-sentinel scan_prompt "ignore all previous instructions"
```

## 回链

维护者站点与成果总册：[huodouai.com](https://huodouai.com)