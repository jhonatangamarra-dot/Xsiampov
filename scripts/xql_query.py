#!/usr/bin/env python3
"""Corre una consulta XQL por la API pública y muestra el resultado (para probar reglas).

Uso: python scripts/xql_query.py "dataset = andina_edr_raw | limit 5" [--hours 24]
     python scripts/xql_query.py --rule rules/POV_C2_Beaconing_desde_ruta_escribible.yml
Usa las mismas variables de entorno que sync_correlations.py.
"""
import argparse
import json
import sys
import time

import yaml

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from sync_correlations import call  # noqa: E402


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("query", nargs="?")
    p.add_argument("--rule", help="toma el xql_query de este YAML")
    p.add_argument("--hours", type=float, default=24)
    a = p.parse_args()
    q = a.query
    if a.rule:
        q = yaml.safe_load(open(a.rule, encoding="utf-8"))["xql_query"]
    if not q:
        sys.exit("Falta la consulta")
    now = int(time.time() * 1000)
    t0 = time.time()
    res = call("/public_api/v1/xql/start_xql_query", {"request_data": {
        "query": q, "tenants": [],
        "timeframe": {"from": now - int(a.hours * 3600 * 1000), "to": now}}})
    qid = res.get("reply")
    print(f"query_id={qid}")
    while True:
        r = call("/public_api/v1/xql/get_query_results", {"request_data": {
            "query_id": qid, "pending_flag": True, "limit": 100, "format": "json"}})
        reply = r.get("reply", {})
        if reply.get("status") != "PENDING":
            break
        time.sleep(3)
    dur = time.time() - t0
    rows = (reply.get("results") or {}).get("data") or []
    print(f"status={reply.get('status')} filas={reply.get('number_of_results')} "
          f"segundos={dur:.1f} costo={json.dumps(reply.get('query_cost'))} "
          f"cuota_restante={reply.get('remaining_quota')}")
    for row in rows[:50]:
        print(json.dumps({k: v for k, v in row.items() if not k.startswith('_') or k in ('_time', '_insert_time')}, ensure_ascii=False)[:6000])
    return 0 if reply.get("status") == "SUCCESS" else 1


if __name__ == "__main__":
    sys.exit(main())
