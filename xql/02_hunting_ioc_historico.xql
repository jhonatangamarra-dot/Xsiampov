// ============ CASO 4: Busqueda historica de IOC ============
// IOCs de la variante 0 del lab (sacar los tuyos con: python run_lab.py iocs)
//   attacker 45.155.200.201 | scanner 91.240.100.111 | C2 185.243.100.173 cdn-dmlcofr.live
//   exfil 193.36.10.196 | implante winlogen.exe sha256 5eb954d9...2957 | cuenta svc_backup
// El rango lo decides tu en cada query (config timeframe o el selector de tiempo).

// 4a. Barrido multi-fuente sobre hot (rapido, sin costo de CU)
config timeframe = 180d
| dataset = andina_edr_raw
| filter _raw_json contains "185.243.100.173" or _raw_json contains "5eb954d972b058cfa32a8a9278341d8b2e9953dd558406b99b1c893c329c2957"
| alter host = json_extract_scalar(sensor, "$.hostname"), proc = json_extract_scalar(process, "$.name"), usr = json_extract_scalar(process, "$.user")
| comp count() as hits, min(_time) as primera_vez, max(_time) as ultima_vez by host, proc, usr

// 4b. Mismo IOC en firewall (raw)
config timeframe = 180d
| dataset = andina_ngfw_raw
| filter _raw_log contains "185.243.100.173" or _raw_log contains "cdn-dmlcofr.live"
| comp count() as hits, min(_time) as primera_vez, max(_time) as ultima_vez

// 4c. Lista de IOCs desde lookup (subir el CSV de run_lab.py iocs como dataset pov_iocs)
config timeframe = 180d
| dataset = andina_edr_raw
| alter rip = json_extract_scalar(network, "$.remote_ip"), sha = json_extract_scalar(process, "$.sha256")
| alter ioc = coalesce(rip, sha)
| join type = inner (dataset = pov_iocs | fields value, indicator_type) as i i.value = ioc
| comp count() as hits, min(_time) as primera_vez by ioc, indicator_type

// 4d. Lo mismo contra archivo (cold): cambia dataset por cold_dataset y acota el rango (cuesta CU)

// Para medir el tiempo: Query Center muestra duracion de cada query. Correr 4a con 7d, 30d, 180d y anotar.
