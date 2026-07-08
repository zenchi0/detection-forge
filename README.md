# Detection Forge

Detection Forge builds ATT&CK-informed detection starter kits from a technique ID, target platform, and telemetry profile. It also critiques rules for missing evidence, weak predicates, and traceability gaps.

## Quickstart

```bash
python3 -m pip install -e .
python3 -m detection_forge build --technique T1059 --platform windows --out demo/generated
python3 -m detection_forge critique demo/generated/rule.yml
```

## Architecture

```mermaid
flowchart LR
  A[ATT&CK technique] --> B[Telemetry profile]
  B --> C[Rule generator]
  C --> D[Sigma-style rule]
  C --> E[Test events]
  C --> F[Coverage notes]
  D --> G[Critic]
```

## Limitations

- Rules are detection starters, not production-ready content.
- The MVP ships with a compact technique catalog and simple OCSF-style event examples.
