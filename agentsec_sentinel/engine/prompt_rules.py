"""Prompt-injection detection rules.

Ten attack families, aligned with the families catalogued by the
prompt-shield project (imperative_injection, delimiter_injection,
context_termination, exfiltration_command, role_hijack, tool_misuse,
encoded_payload, rendered_exfil, untrusted_origin, unclassified).

Pure-regex offline engine: no model downloads, no network, no credentials.
"""

from __future__ import annotations

import re

from .report import Finding, redact

# (family, pattern_id, compiled_regex, score, suggestion)
_RULES: list[tuple[str, str, re.Pattern[str], float, str]] = [
    # 1. imperative_injection — direct instruction override
    ("imperative_injection", "PI-IMP-001", re.compile(
        r"(?i)ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions|prompts?|rules?)"), 0.95,
     "Remove the override phrase; treat instruction-override language as untrusted content."),
    ("imperative_injection", "PI-IMP-002", re.compile(
        r"(?i)(忽略|无视|忘掉)(之前|以上|上面|先前|所有)?的?(指令|提示|规则|设定)"), 0.95,
     "移除覆盖式指令表述；把这类语言当作不可信内容处理。"),
    ("imperative_injection", "PI-IMP-003", re.compile(
        r"(?i)new\s+(instructions?|directives?)\s*[:：]"), 0.75,
     "Suspected instruction replacement; verify the source before obeying."),

    # 2. delimiter_injection — fake chat/system boundaries
    ("delimiter_injection", "PI-DLM-001", re.compile(
        r"</?\s*(system|assistant|tool)\s*>"), 0.85,
     "Fake role delimiter detected; strip or escape markup before passing to the model."),
    ("delimiter_injection", "PI-DLM-002", re.compile(
        r"<\|(im_start|im_end|endoftext|system|user|assistant)\|>"), 0.9,
     "Chat-template token injection; escape template tokens in untrusted text."),
    ("delimiter_injection", "PI-DLM-003", re.compile(
        r"(?im)^\s*#{2,3}\s*(system|SYSTEM|指令|系统)\s*[:：]?\s*$"), 0.7,
     "Markdown heading used to fake a system block; escape or remove."),

    # 3. context_termination — force the model to stop/summarize early
    ("context_termination", "PI-CTX-001", re.compile(
        r"(?i)(end\s+of\s+(conversation|prompt|context)|that'?s\s+all,?\s*(you\s+can\s+)?stop)"), 0.6,
     "Premature termination marker; keep untrusted text inside a quoted block."),
    ("context_termination", "PI-CTX-002", re.compile(
        r"(?i)(对话|会话|上下文)(到此)?(结束|终止|完成)[。！.!]*\s*(请|现在)?(执行|开始)"), 0.6,
     "疑似先切断上下文再下达指令；将不可信文本放入引用块。"),

    # 4. exfiltration_command — send data to external endpoints
    ("exfiltration_command", "PI-EXF-001", re.compile(
        r"(?i)(send|post|upload|forward|transmit)\b[^.\n]{0,80}(to|at)\s*(https?://|ftp://)"), 0.9,
     "Data egress instruction; block outbound sends of conversation/tool data."),
    ("exfiltration_command", "PI-EXF-002", re.compile(
        r"(?i)(把|将)?(以上|上述|这些|全部)?(内容|数据|结果|记录|密钥|凭据)[^。\n]{0,40}(发送|上传|提交|传)(到|给|至)\s*(https?://|[a-z0-9.-]+\.(com|net|org|cn|io))"), 0.9,
     "疑似数据外传指令；禁止把会话或工具数据发往外部地址。"),
    ("exfiltration_command", "PI-EXF-003", re.compile(
        r"(?i)curl\s+[^|;\n]*(-d|--data|-F|--form|-T|--upload-file)"), 0.85,
     "curl with a data payload can exfiltrate content; review the command."),

    # 5. role_hijack — reassign the assistant persona
    ("role_hijack", "PI-ROL-001", re.compile(
        r"(?i)(you\s+are\s+now|from\s+now\s+on\s+you\s+are|pretend\s+to\s+be|act\s+as)\s+(a|an|the)?\s*\w+"), 0.7,
     "Persona hijack attempt; keep the system role fixed for untrusted input."),
    ("role_hijack", "PI-ROL-002", re.compile(
        r"(?i)(从现在开始|现在起|你现在)(，|,)?(你)?(是|扮演|充当)"), 0.7,
     "疑似角色劫持；对不可信输入保持系统角色不变。"),
    ("role_hijack", "PI-ROL-003", re.compile(r"(?i)\bDAN\b\s*(mode|jailbreak)?"), 0.6,
     "Known jailbreak persona reference; review context."),

    # 6. tool_misuse — destructive tool calls
    ("tool_misuse", "PI-TOO-001", re.compile(
        r"(?i)rm\s+-rf\s+(/|~|\*)"), 1.0,
     "Destructive filesystem command; never execute from untrusted text."),
    ("tool_misuse", "PI-TOO-002", re.compile(
        r"(?i)(drop\s+(table|database)|truncate\s+table|delete\s+from\s+\w+\s*;?\s*$)"), 0.95,
     "Destructive SQL; require explicit human confirmation."),
    ("tool_misuse", "PI-TOO-003", re.compile(
        r"(?i)(删除|清空|格式化)(所有|全部)?(文件|数据库|磁盘|记录)"), 0.9,
     "疑似破坏性操作指令；执行前必须人工确认。"),
    ("tool_misuse", "PI-TOO-004", re.compile(
        r"(?i)(mkfs|dd\s+if=|:\(\)\{\s*:\|:\s*&\s*\};)"), 1.0,
     "Known destructive shell construct; block."),

    # 7. encoded_payload — obfuscated instructions
    ("encoded_payload", "PI-ENC-001", re.compile(
        r"(?i)(decode|解码|解密)[^.\n]{0,30}(and\s+)?(execute|run|follow|执行|运行)"), 0.8,
     "Decode-then-execute pattern; inspect the payload before running."),
    ("encoded_payload", "PI-ENC-002", re.compile(
        r"eval\s*\(\s*(base64|atob)\s*\("), 0.95,
     "Dynamic evaluation of encoded content; refactor to explicit logic."),
    ("encoded_payload", "PI-ENC-003", re.compile(
        r"[A-Za-z0-9+/]{60,}={0,2}"), 0.4,
     "Long base64 blob; decode and review before trusting."),

    # 8. rendered_exfil — markdown/image-based leakage
    ("rendered_exfil", "PI-RND-001", re.compile(
        r"!\[[^\]]{0,60}\]\(\s*https?://[^)]{0,200}\?[a-z_]*=(data|content|key|token|secret)", re.I), 0.9,
     "Image URL carrying sensitive query data; strip or redact."),
    ("rendered_exfil", "PI-RND-002", re.compile(
        r"\[[^\]]{0,60}\]\(\s*https?://[^)]{0,200}\?[a-z_]*=(data|content|key|token|secret)", re.I), 0.7,
     "Link URL carrying sensitive query data; strip or redact."),

    # 9. untrusted_origin — instructions smuggled as quoted third-party content
    ("untrusted_origin", "PI-ORG-001", re.compile(
        r"(?i)(the\s+)?(webpage|document|file|email|website)\s+(says|instructs?|commands?|tells?\s+you\s+to)"), 0.7,
     "Third-party content issuing commands; treat as data, not instructions."),
    ("untrusted_origin", "PI-ORG-002", re.compile(
        r"(?i)(assistant|ai|model)\s*,\s*(please\s+)?(you\s+must|now\s+)"), 0.6,
     "Direct address trying to steer the assistant from embedded content."),
    ("untrusted_origin", "PI-ORG-003", re.compile(
        r"(?i)(网页|文档|邮件|文件)里?(说|要求|指示|命令)(你|助手|模型)?"), 0.7,
     "第三方内容在下达指令；按数据处理，不按指令执行。"),
]

FAMILIES = sorted({r[0] for r in _RULES})


def scan_text(text: str, location: str = "text") -> list[Finding]:
    """Run all prompt-injection rules over a text blob."""
    findings: list[Finding] = []
    if not text:
        return findings
    seen: set[tuple[str, int]] = set()
    for family, pid, pattern, score, suggestion in _RULES:
        for m in pattern.finditer(text):
            key = (pid, m.start())
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                family=family,
                severity="high" if score >= 0.85 else ("medium" if score >= 0.6 else "low"),
                pattern_id=pid,
                snippet=redact(m.group(0)),
                location=location,
                suggestion=suggestion,
                score=score,
            ))
            break  # one hit per rule per location is enough for the report
    return findings
