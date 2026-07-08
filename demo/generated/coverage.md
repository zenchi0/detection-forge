# Coverage Notes

- Technique: T1059 - Command and Scripting Interpreter
- Platform: windows
- OCSF class: Process Activity
- Required fields: process.name, process.command_line, actor.user.name, device.hostname
- Validation: replay `tests/events.jsonl` and confirm one malicious event matches.
- Analyst review: confirm environment-specific admin tooling before enabling.
