import os
import uuid
import subprocess
import json
import concurrent.futures
from flask import Flask, request, jsonify, Response
from parser import parse_verapdf_output, extract_pdf_metadata, extract_pdfa_profile, extract_pdfa_from_xmp

app = Flask(__name__, static_folder='static', static_url_path='')

MAX_UPLOAD_MB   = int(os.environ.get('MAX_UPLOAD_MB', 150))
app.config['MAX_CONTENT_LENGTH'] = MAX_UPLOAD_MB * 1024 * 1024
UPLOAD_FOLDER   = "/tmp"
VERAPDF_TIMEOUT = int(os.environ.get('VERAPDF_TIMEOUT', 120))


def _warmup_verapdf():
    try:
        subprocess.run(["verapdf", "--version"], capture_output=True, text=True, timeout=30)
    except Exception:
        pass


# ─────────────────────────────────────────────────────────────────────────────
# Tarefas isoladas para execução em threads
# ─────────────────────────────────────────────────────────────────────────────

def _run_verapdf(temp_path):
    """Executa veraPDF e retorna o chunk JSON correspondente."""
    try:
        result_vera = subprocess.run(
            ["verapdf", "--format", "text", "--maxfailures", "1", temp_path],
            capture_output=True, text=True, timeout=VERAPDF_TIMEOUT
        )
        stdout       = result_vera.stdout
        pdfa_profile = extract_pdfa_profile(stdout)
        is_compliant = (
            "PASS" in stdout or
            'compliant="true"' in stdout or
            "isCompliant: true" in stdout
        )
        return {
            "step":        "verapdf",
            "pdf_a":       is_compliant,
            "pdfa_perfil": pdfa_profile
        }

    except subprocess.TimeoutExpired:
        return {
            "step":  "verapdf_error",
            "error": f"Tempo limite do veraPDF excedido ({VERAPDF_TIMEOUT}s)."
        }
    except FileNotFoundError:
        return {
            "step":  "verapdf_error",
            "error": "veraPDF não encontrado no servidor."
        }
    except Exception as e:
        return {
            "step":  "verapdf_error",
            "error": f"Erro ao executar veraPDF: {str(e)}"
        }


def _run_icp_brasil(temp_path, orig_filename):
    """Executa validação ICP-Brasil via pyhanko e retorna o chunk JSON."""
    try:
        from validator import validate_icp_brasil
        iti_result = validate_icp_brasil(temp_path, orig_filename)
        return {
            "step": "iti",
            "iti":  iti_result
        }
    except Exception as e:
        return {
            "step":  "iti_error",
            "error": f"Erro na validação ICP-Brasil: {str(e)}"
        }


# ─────────────────────────────────────────────────────────────────────────────
# Rotas
# ─────────────────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return app.send_static_file('index.html')


@app.route('/validate', methods=['POST'])
def validate_pdf():
    if 'file' not in request.files:
        return jsonify({"error": "Nenhum arquivo enviado"}), 400

    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "Nome de arquivo vazio"}), 400

    file_uuid = str(uuid.uuid4())
    temp_path = os.path.join(UPLOAD_FOLDER, f"{file_uuid}.pdf")
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)

    try:
        file.save(temp_path)
        with open(temp_path, "rb") as f:
            header = f.read(5)
        if not header.startswith(b"%PDF-"):
            os.remove(temp_path)
            return jsonify({"error": "O arquivo enviado não é um PDF válido (cabeçalho incorreto)"}), 400
    except Exception as e:
        if os.path.exists(temp_path):
            os.remove(temp_path)
        return jsonify({"error": f"Erro ao salvar arquivo: {str(e)}"}), 400

    orig_filename = file.filename

    def generate():
        try:
            # ── Passo 1: Metadados via pypdf (rápido) + XMP PDF/A ────────────
            metadata = extract_pdf_metadata(temp_path)
            pdfa_xmp = metadata.get("pdfa_xmp", {})

            yield json.dumps({
                "step":                 "metadata",
                "nome":                 orig_filename,
                "versao_pdf":           metadata["versao_pdf"],
                "ultima_modificacao":   metadata["ultima_modificacao"],
                "modificado_por":       metadata["modificado_por"],
                "num_versoes":          metadata["num_versoes"],
                "tem_assinatura":       metadata["tem_assinatura"],
                "assinaturas":          metadata["assinaturas"],
                # XMP: declaração de PDF/A embutida nos metadados
                "pdfa_xmp_declarado":   pdfa_xmp.get("declarado", False),
                "pdfa_xmp_perfil":      pdfa_xmp.get("perfil"),
                "pdfa_xmp_parte":       pdfa_xmp.get("parte"),
                "pdfa_xmp_conformidade": pdfa_xmp.get("conformidade"),
            }, ensure_ascii=False) + "\n"

            # ── Passo 2+3: veraPDF + ICP-Brasil em PARALELO ──────────────────
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
                futures = []
                if pdfa_xmp.get("declarado", False):
                    future_verapdf = executor.submit(_run_verapdf, temp_path)
                    futures.append(future_verapdf)
                else:
                    # Envia o resultado do veraPDF negativo instantaneamente
                    yield json.dumps({
                        "step":        "verapdf",
                        "pdf_a":       False,
                        "pdfa_perfil": None,
                        "nao_declarado": True
                    }, ensure_ascii=False) + "\n"

                future_icp = executor.submit(_run_icp_brasil, temp_path, orig_filename)
                futures.append(future_icp)

                for future in concurrent.futures.as_completed(futures):
                    try:
                        chunk = future.result()
                        yield json.dumps(chunk, ensure_ascii=False) + "\n"
                    except Exception as e:
                        yield json.dumps({
                            "step":  "error",
                            "error": f"Erro em tarefa paralela: {str(e)}"
                        }, ensure_ascii=False) + "\n"

        except Exception as e:
            yield json.dumps({
                "step":  "error",
                "error": f"Erro inesperado no servidor: {str(e)}"
            }, ensure_ascii=False) + "\n"
        finally:
            if os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except Exception as ex:
                    print(f"[Backend] Falha ao remover '{temp_path}': {ex}")

    return Response(generate(), mimetype='application/x-ndjson')


if __name__ == '__main__':
    try:
        from boot_certs import download_trust_anchors
        download_trust_anchors()
    except Exception as e:
        print(f"[boot] Aviso ao baixar certificados: {e}")

    _warmup_verapdf()
    app.run(host='0.0.0.0', port=3155, threaded=True, debug=False)
