#!/usr/bin/env bash
# generate-certs.sh — Grupo 4 / ITIZ2302 / Hardening SSRF
# Genera una PKI interna de laboratorio: CA + certificado de servidor
# (internal-admin-service) + certificado de cliente (frontend-service).
# Uso: bash generate-certs.sh   (ejecutar DESDE la carpeta hardening/certs)

set -euo pipefail
cd "$(dirname "$0")"

echo "== Generando CA =="
openssl genrsa -out ca.key 2048
openssl req -x509 -new -nodes -key ca.key -sha256 -days 365 -out ca.crt \
  -subj "/C=EC/O=Grupo4-Lab/CN=SSRF-Lab-Internal-CA"

echo "== Generando certificado de servidor (internal-admin-service) =="
openssl genrsa -out server.key 2048
openssl req -new -key server.key -out server.csr \
  -subj "/C=EC/O=Grupo4-Lab/CN=internal-admin-service"
cat > server.ext << 'EOF'
subjectAltName = DNS:internal-admin-service
EOF
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 365 -sha256 -extfile server.ext

echo "== Generando certificado de cliente (frontend-service) =="
openssl genrsa -out client.key 2048
openssl req -new -key client.key -out client.csr \
  -subj "/C=EC/O=Grupo4-Lab/CN=frontend-service"
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out client.crt -days 365 -sha256

rm -f server.csr client.csr server.ext ca.srl
echo "== Listo: ca.crt, server.crt/key, client.crt/key en $(pwd) =="
openssl verify -CAfile ca.crt server.crt client.crt
