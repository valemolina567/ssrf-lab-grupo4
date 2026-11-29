# Endurecimiento de Seguridad (Hardening) — Mitigación de SSRF

## 1. Contramedidas Implementadas

1. **Validación estricta y Allowlist (`frontend-service`)**:
   - Restricción de esquemas únicamente a `http` y `https`.
   - Lista blanca explícita de dominios permitidos (`ALLOWED_DOMAINS`).
   - Resolución DNS previa con validación de IP (`ipaddress`) bloqueando rangos privados RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`, `::1`) y link-local/metadata (`169.254.0.0/16`).
   - Deshabilitación de redirecciones HTTP automáticas (`allow_redirects=False`) para evitar bypasses mediante *Open Redirect*.
2. **Segmentación de Red (Principio de Mínimo Privilegio)**:
   - Separación en tres redes: `public-net`, `admin-mtls-net` (interna) y `metadata-isolated-net` (interna).
   - `frontend-service` ya no comparte interfaz de red con `fake-metadata`.
3. **Autenticación Mutua (mTLS)**:
   - PKI interna (`ca.crt`) con certificados individuales para servidor (`internal-admin-service`) y cliente (`frontend-service`), exigiendo `ssl.CERT_REQUIRED`.
4. **Monitoreo y Alertas**:
   - Emisión de eventos `SECURITY_ALERT` ante intentos de acceso a rangos internos, dominios no autorizados o fallos de mTLS.

---

## 2. Comandos de Ejecución y Pruebas (Antes vs. Después)

### Levantar entorno endurecido
```bash
cd hardening
bash certs/generate-certs.sh
docker compose -f docker-compose.hardened.yml up --build -d
curl -s http://localhost:8080/health
```

### Prueba 1 — Ruta legítima (mTLS correcto) debe seguir funcionando
```bash
curl -s http://localhost:8080/internal-status
```
Resultado esperado: `{"service":"internal-admin-service","mode":"hardened","mtls":"required"}` (HTTP 200).
Esto demuestra que el hardening **no rompe la funcionalidad legítima**: `frontend-service` sí puede
hablar con `internal-admin-service` cuando usa su certificado de cliente autorizado.

### Prueba 2 — Reintento EXACTO del ataque de P3 (debe fallar ahora)
```bash
curl -s -w "\nHTTP:%{http_code}\n" "http://localhost:8080/preview?url=http://internal-admin-service:5001/admin/users"
curl -s -w "\nHTTP:%{http_code}\n" "http://localhost:8080/preview?url=http://internal-admin-service:5001/admin/config"
curl -s -w "\nHTTP:%{http_code}\n" "http://localhost:8080/preview?url=http://fake-metadata/latest/meta-data/iam/security-credentials/lab-ec2-role"
```
Resultado esperado (los tres): HTTP **403**, cuerpo
`{"error":"Solicitud bloqueada por política de seguridad","reason":"El dominio '...' no está en la lista de destinos permitidos"}`,
y en los logs de `frontend-service` una línea `SECURITY_ALERT [SSRF_BLOCKED] ...` por cada intento.

También se puede reusar directamente el script de P3 apuntándolo al frontend endurecido:
```bash
BASE_URL=http://localhost:8080 ADMIN_HOST=internal-admin-service:5001 METADATA_HOST=fake-metadata \
  bash ../attack-guide/exploit-ssrf.sh
```
(las fases 2 y 3 deben salir como bloqueadas; antes del hardening salían como exitosas).

### Prueba 3 — mTLS rechaza a quien no tiene certificado de cliente válido
```bash
curl -k -w "HTTP:%{http_code}\n" https://localhost:8443/admin/users   # directo, sin pasar por frontend
```
Resultado esperado: la conexión falla en el handshake TLS (no llega a responder HTTP), porque
`internal-admin-service` exige `ssl.CERT_REQUIRED` y ese `curl` no presenta certificado.

---

## 3. Evidencia capturada (antes vs. después)

| Prueba | Antes del hardening | Después del hardening |
|---|---|---|
| `GET /preview?url=...internal-admin-service.../admin/users` | HTTP 200, expone 3 usuarios | HTTP 403, `SSRF_BLOCKED` |
| `GET /preview?url=...internal-admin-service.../admin/config` | HTTP 200, expone `db_password` y `api_key` | HTTP 403, `SSRF_BLOCKED` |
| `GET /preview?url=...fake-metadata...credentials/lab-ec2-role` | HTTP 200, expone credenciales IAM falsas | HTTP 403, `SSRF_BLOCKED` |
| `GET /internal-status` (ruta legítima vía mTLS) | No existía | HTTP 200, funciona normalmente |
| Acceso directo a `internal-admin-service` sin cert de cliente | N/A (puerto ya no publicado) | Rechazado en el handshake TLS |

Ver `evidencia-hardening.txt` para la salida cruda de estos comandos.

---

## 4. Procedimiento de rollback

Si el hardening rompe algo que el equipo necesita para otra parte de la sustentación:

1. El entorno original de P1-P3 vive intacto en `lab-environment/` y no fue modificado por este hardening
   (todos los cambios están aislados en `hardening/`).
2. Para volver al entorno vulnerable: `docker compose -f hardening/docker-compose.hardened.yml down`
   y luego `docker compose -f lab-environment/docker-compose.yml up --build` como de costumbre.
3. Si se necesita ajustar la allowlist sin perder el resto del hardening, solo se edita el set
   `ALLOWED_DOMAINS` en `hardening/frontend-service/app.py` y se reconstruye únicamente ese servicio:
   `docker compose -f docker-compose.hardened.yml up --build -d frontend-service`.
4. Los certificados (`certs/`) son autogenerados y descartables: si se corrompen o expiran,
   `bash certs/generate-certs.sh` los regenera desde cero sin afectar el resto del código.
