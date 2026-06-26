import multiprocessing
import subprocess

bind         = "0.0.0.0:3155"
worker_class = "gthread"

# 2 processos × 4 threads = 8 requisições simultâneas
# Cada worker Python ~60–100 MB RAM
workers  = 2
threads  = 4

# veraPDF JVM pode levar até 120 s em PDFs grandes (até 150 MB)
timeout         = 180
graceful_timeout= 30
keepalive       = 5

loglevel   = "info"
accesslog  = "-"
errorlog   = "-"

# Tamanho máximo do body da requisição (50 MB de PDF)
limit_request_line   = 0
limit_request_fields = 200


def on_starting(server):
    """
    Executado UMA VEZ antes de qualquer worker ser criado.
    Baixa as cadeias ICP-Brasil caso ainda não estejam em disco.
    Não é fatal — se falhar, a validação local retorna mensagem informativa.
    """
    try:
        from boot_certs import download_trust_anchors
        download_trust_anchors()
    except Exception as exc:
        server.log.warning(f"[certs] Falha ao baixar cadeias ICP-Brasil: {exc}")


def post_fork(server, worker):
    """
    Executado APÓS cada worker ser criado (fork).
    Pré-aquece a JVM do veraPDF para eliminar cold-start de 15–20 s.
    """
    try:
        server.log.info(f"[Worker {worker.pid}] Pré-aquecendo veraPDF...")
        subprocess.run(
            ["verapdf", "--version"],
            capture_output=True, text=True, timeout=30
        )
        server.log.info(f"[Worker {worker.pid}] veraPDF aquecido.")
    except Exception as e:
        server.log.warning(f"[Worker {worker.pid}] Falha no pré-aquecimento do veraPDF: {e}")
