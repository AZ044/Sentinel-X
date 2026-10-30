#!/usr/bin/env python3
import sys, json

raw = sys.stdin.read().strip()
if not raw:
    print("  (aucune alerte pour cette règle)")
    sys.exit(0)
try:
    a = json.loads(raw)
except Exception:
    print("  (ligne d'alerte illisible)")
    sys.exit(0)

rule = a.get("rule", {})
data = a.get("data", {})
mitre = rule.get("mitre", {}).get("id")
print(f"  rule.id={rule.get('id')} level={rule.get('level')} mitre={mitre}")
print(f"  description: {rule.get('description')}")
print(f"  source_ip={data.get('source_ip')} remote_addr={data.get('remote_addr')} "
      f"event_type={data.get('event_type')}")
