#!/usr/bin/env python3
"""
sync_correlations.py — Detection as code para Cortex XSIAM.

Lee las reglas de correlación en YAML (mismo formato que los content packs de
demisto/content, carpeta CorrelationRules/) y las crea o actualiza en el tenant con
la API pública:

  POST /public_api/v1/correlations/get     (busca por nombre para saber si ya existe)
  POST /public_api/v1/correlations/insert  (sin rule_id = crea, con rule_id = actualiza)

Variables de entorno:
  XSIAM_API_URL      https://api-<tenant>.xdr.<region>.paloaltonetworks.com
  XSIAM_API_KEY      la API key
  XSIAM_API_KEY_ID   el ID numérico de la key
  XSIAM_API_KEY_TYPE standard (por defecto) | advanced

Uso:
  python scripts/sync_correlations.py --rules rules/ --dry-run   # valida y muestra el payload
  python scripts/sync_correlations.py --rules rules/             # sube al tenant
  python scripts/sync_correlations.py --rules rules/ --only "POV - C2*"
"""

from __future__ import annotations

import argparse
import fnmatch
import glob
import hashlib
import json
import os
import secrets
import string
import sys
import time
import urllib.error
import urllib.request

import yaml

API_FIELDS = [
    "rule_id", "name", "severity", "xql_query", "is_enabled", "description", "action",
    "dataset", "alert_name", "alert_category", "alert_type", "alert_domain",
    "alert_description", "alert_fields", "execution_mode", "search_window",
    "simple_schedule", "timezone", "crontab", "suppression_enabled",
    "suppression_duration", "suppression_fields", "user_defined_severity",
    "user_defined_category", "mitre_defs", "investigation_query_link",
    "drilldown_query_timeframe", "mapping_strategy", "lookup_mapping",
]
REQUIRED = ["name", "xql_query", "dataset", "is_enabled", "suppression_enabled", "execution_mode"]


def load_rules(folder: str) -> list[dict]:
    rules = []
    for path in sorted(glob.glob(os.path.join(folder, "*.yml")) +
                       glob.glob(os.path.join(folder, "*.yaml"))):
        with open(path, encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
        rule = {k: raw.get(k) for k in API_FIELDS}
        # En los content packs suppression_fields viene como "a|b|c"; la API usa lista.
        sf = rule.get("suppression_fields")
        if isinstance(sf, str):
            rule["suppression_fields"] = [x for x in sf.split("|") if x]
        if rule.get("is_enabled") is None:
            rule["is_enabled"] = True
        if rule.get("execution_mode") == "REAL_TIME":
            rule["crontab"] = rule["search_window"] = rule["timezone"] = None
        errors = [f for f in REQUIRED if rule.get(f) in (None, "")]
        if rule.get("action", "ALERTS") == "ALERTS" and not rule.get("severity"):
            errors.append("severity (obligatorio con action=ALERTS)")
        if rule.get("execution_mode") == "SCHEDULED" and not rule.get("crontab"):
            errors.append("crontab (obligatorio con SCHEDULED)")
        if errors:
            sys.exit(f"[ERROR] {path}: faltan {', '.join(errors)}")
        if rule.get("rule_id") is None:
            rule.pop("rule_id")          # sin rule_id = crear
        rule["_file"] = os.path.basename(path)
        rules.append(rule)
    return rules


def headers() -> dict:
    key, key_id = os.environ["XSIAM_API_KEY"], os.environ["XSIAM_API_KEY_ID"]
    h = {"Content-Type": "application/json", "x-xdr-auth-id": str(key_id)}
    if os.environ.get("XSIAM_API_KEY_TYPE", "standard").lower() == "advanced":
        nonce = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(64))
        ts = str(int(time.time() * 1000))
        h.update({"x-xdr-nonce": nonce, "x-xdr-timestamp": ts,
                  "Authorization": hashlib.sha256(f"{key}{nonce}{ts}".encode()).hexdigest()})
    else:
        h["Authorization"] = key
    return h


def call(path: str, body: dict) -> dict:
    url = os.environ["XSIAM_API_URL"].rstrip("/") + path
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers(),
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=60) as res:
            return json.loads(res.read() or b"{}")
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:800]
        hint = {401: "API key o key ID incorrectos", 402: "licencia",
                403: "la key no tiene el permiso RBAC de correlation rules"}.get(e.code, "")
        raise RuntimeError(f"HTTP {e.code} en {path} {hint}\n{detail}") from None


def list_rules() -> list[dict]:
    """Todas las reglas custom del tenant, en páginas de 100 (el máximo de la API).
    Busca la lista dentro de la respuesta sin depender del nombre exacto de la llave."""
    todas: list[dict] = []
    for desde in range(0, 2000, 100):
        res = call("/public_api/v1/correlations/get", {"request_data": {
            "filters": [], "search_from": desde, "search_to": desde + 100}})
        reply = res.get("reply", res)
        pagina = reply if isinstance(reply, list) else next(
            (v for v in (reply or {}).values()
             if isinstance(v, list) and (not v or isinstance(v[0], dict))), None)
        if pagina is None:
            print(f"[aviso] respuesta de correlations/get sin lista: {json.dumps(reply)[:300]}")
            break
        todas.extend(pagina)
        if len(pagina) < 100:
            break
    return todas


def ids_by_name(rules: list[dict], name: str) -> list[int]:
    return sorted(int(r.get("rule_id") or r.get("id")) for r in rules
                  if r.get("name") == name and (r.get("rule_id") or r.get("id")))


def delete_rule(rid: int) -> None:
    call("/public_api/v1/correlations/delete", {"request_data": {
        "filters": [{"field": "rule_id", "operator": "EQ", "value": rid}]}})


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--rules", default="rules")
    p.add_argument("--only", default=None, help="patrón glob sobre el nombre de la regla")
    p.add_argument("--dry-run", action="store_true")
    a = p.parse_args()

    rules = load_rules(a.rules)
    if a.only:
        rules = [r for r in rules if fnmatch.fnmatch(r["name"], a.only)]
    print(f"{len(rules)} regla(s) válidas en {a.rules}/")

    fallas = 0
    actuales = [] if a.dry_run else list_rules()
    if not a.dry_run:
        print(f"{len(actuales)} regla(s) custom en el tenant")
    for r in rules:
        f = r.pop("_file")
        if a.dry_run:
            print(f"--- {f}\n{json.dumps({'request_data': [r]}, indent=2, ensure_ascii=False)}")
            continue
        try:
            ids = ids_by_name(actuales, r["name"])
            rid = ids[-1] if ids else None
            if rid:
                r["rule_id"] = rid
            res = call("/public_api/v1/correlations/insert", {"request_data": [r]})
            reply = res.get("reply", res)
            if isinstance(reply, dict) and reply.get("errors"):
                raise RuntimeError(json.dumps(reply["errors"], ensure_ascii=False))
            # Limpieza: si hay copias con el mismo nombre (de corridas anteriores), deja solo una
            for dup in ids[:-1]:
                delete_rule(dup)
                print(f"    duplicado {dup} eliminado")
        except RuntimeError as exc:
            fallas += 1
            print(f"[ERROR] {r['name']} ({f}): {exc}")
            continue
        verbo = f"actualizada (id {rid})" if rid else "creada"
        print(f"[OK] {r['name']} {verbo}  ({f})  respuesta={json.dumps(reply)[:300]}")
    print(f"Resultado: {len(rules) - fallas} OK, {fallas} con error")
    return 1 if fallas else 0


if __name__ == "__main__":
    sys.exit(main())
