// ============ CASO 1: Retencion, archivo y costo de recuperacion ============

// 1a. Inventario hot/cold por dataset: Settings > Data Management > Dataset Management
//     (columnas Hot Range, Cold Range, Total Days Stored, Total Size Stored)

// 1b. Busqueda en archivo (cold storage). Consume Compute Units:
//     1 CU por cada 35 GB escaneados, cobrado por DIA completo tocado.
//     Tip de costo: acotar el rango a los dias exactos y filtrar temprano.
config timeframe between "2026-05-25 00:00:00 -0500" and "2026-06-05 00:00:00 -0500"
| cold_dataset = andina_edr_raw
| filter _raw_json contains "185.243."
| fields _time, _raw_json
| limit 100

// 1c. Datos historicos importados (Import historical data into cold storage) quedan como archive_<dataset>
cold_dataset = archive_andina_edr_raw
| filter _raw_json contains "winlogen.exe"
| limit 100

// 1d. Lo recalentado queda en cache hot 24 h sin costo extra (se extiende hasta 7 dias si se reconsulta):
//     repetir 1b y mostrar en Query Center que la segunda corrida no vuelve a cobrar.
