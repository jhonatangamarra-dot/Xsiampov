// ============ CASO 3: Identidades del ataque (pivoteo desde el case) ============
// Todo lo que toco el host comprometido, agrupado por usuario/proceso/destino
dataset = andina_edr_raw
| filter json_extract_scalar(sensor, "$.hostname") = "WEB-DMZ-01"
| alter cat = json_extract_scalar(event, "$.category"), proc = json_extract_scalar(process, "$.name"),
        usr = json_extract_scalar(process, "$.user"), rip = json_extract_scalar(network, "$.remote_ip"),
        parent = json_extract_scalar(parent, "$.name"), cmd = json_extract_scalar(process, "$.cmdline")
| comp count() as eventos, values(rip) as destinos, values(cmd) as comandos by cat, parent, proc, usr
| sort desc eventos
