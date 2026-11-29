"""
internal-admin-service (ENDURECIDO)
Solo acepta conexiones HTTPS con certificado de cliente válido (mTLS),
firmado por la CA interna del laboratorio. Datos 100% ficticios.
"""
import logging
import ssl
from flask import Flask, request, jsonify

app = Flask(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s [internal-admin-hardened] %(message)s")
logger = logging.getLogger("internal-admin-hardened")


@app.before_request
def log_request():
    # En mTLS, el certificado de cliente ya fue verificado por el servidor TLS
    # antes de que la petición llegue aquí (si no es válido, la conexión se corta antes).
    logger.info("%s %s desde %s (mTLS verificado)", request.method, request.path, request.remote_addr)


@app.get("/health")
def health():
    return jsonify(status="ok", mode="hardened-mtls")


@app.get("/status")
def status():
    # Endpoint legítimo que SÍ expone frontend-service vía /internal-status
    return jsonify(service="internal-admin-service", mode="hardened", mtls="required")


@app.get("/admin/users")
def users():
    return jsonify(users=[
        {"id": 1, "user": "admin", "role": "superadmin"},
        {"id": 2, "user": "maria.lopez", "role": "finance"},
        {"id": 3, "user": "jperez", "role": "support"},
    ])


@app.get("/admin/config")
def config():
    return jsonify(
        db_host="db.internal.lab",
        db_password="FAKE-PASSWORD-123",   # ficticio
        api_key="FAKE-INTERNAL-API-KEY",   # ficticio
    )


if __name__ == "__main__":
    # mTLS: exige y verifica certificado de cliente firmado por nuestra CA
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile="/app/certs/server.crt", keyfile="/app/certs/server.key")
    context.load_verify_locations(cafile="/app/certs/ca.crt")
    context.verify_mode = ssl.CERT_REQUIRED
    app.run(host="0.0.0.0", port=8443, ssl_context=context, threaded=True)
