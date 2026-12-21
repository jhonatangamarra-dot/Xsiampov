# XSIAM PoV: detection as code, retención e IOC histórico

Kit de la PoV de Cortex XSIAM sobre el lab [xsiam-lab](https://github.com/shiki-ancarex/xsiam-lab).

| Carpeta | Qué es |
|---|---|
| `rules/` | Reglas de correlación en YAML (formato de content pack de demisto/content) |
| `scripts/sync_correlations.py` | Crea o actualiza las reglas en XSIAM vía `/public_api/v1/correlations/insert` |
| `.github/workflows/deploy-xsiam.yml` | PR = validación en seco; merge a `main` = despliegue al tenant |
| `simulator_addons/pov_inject.py` | Mini campaña con IOCs para el simulador del lab (hoy, hace N días o como archivo para cold) |
| `parsing/` | Parsing rules para que `_time` sea la fecha del evento |
| `xql/` | Queries de la demo: archivo y costo en CU, hunting de IOC histórico, identidades del case |

## Flujo de reglas desde GitHub

1. Editar o agregar un `.yml` en `rules/` y abrir un PR: el workflow valida.
2. Merge a `main`: el job `deploy` sube las reglas. Si ya existe una regla con ese `name`, la actualiza.
3. Sin CI: `git pull` y luego

```bash
pip install pyyaml
export XSIAM_API_URL=https://api-<tenant>.xdr.us.paloaltonetworks.com
export XSIAM_API_KEY=...  XSIAM_API_KEY_ID=...
python scripts/sync_correlations.py --rules rules --dry-run
python scripts/sync_correlations.py --rules rules
```

## Configuración del repo

- Secrets: `XSIAM_API_URL`, `XSIAM_API_KEY`, `XSIAM_API_KEY_ID`.
- Variable opcional `XSIAM_API_KEY_TYPE=advanced` si la key es Advanced.
- Environment `xsiam-pov` (Settings > Environments) si se quiere aprobación manual antes de desplegar.
- La API key necesita el permiso RBAC de correlation rules.

## Reglas

| Regla | Fuente | Severidad | Identidades al issue |
|---|---|---|---|
| C2 Beaconing desde ruta escribible | andina_edr_raw | High | host, IP local/remota, puerto, proceso, ruta, usuario |
| Fuerza bruta + éxito privilegiado sin MFA | andina_idp_raw | Medium | usuario, host e IP origen |
| Coincidencia con IOC de la lista | andina_edr_raw + lookup `pov_iocs` | High | host, IPs, proceso, hash, usuario |

## Preparar el lab

1. Crear los 4 HTTP collectors y `config.json` del lab; `python run_lab.py check`.
2. Cargar `parsing/andina_parsing_rules.xif`.
3. `python run_lab.py baseline --hours 48 --eps-scale 0.4`
4. Copiar `simulator_addons/pov_inject.py` a `xsiam-lab/simulator/` y sembrar:
   `python pov_inject.py --days-ago 120 --run-id pov-hist` y `python pov_inject.py --minutes-ago 90`.
5. `python run_lab.py iocs` y subir el CSV como lookup dataset `pov_iocs`.

Los flags globales del lab (`--dry-run`, `--out`) van antes del subcomando.
