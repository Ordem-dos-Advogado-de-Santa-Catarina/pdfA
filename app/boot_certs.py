"""
boot_certs.py — Baixa as cadeias de certificados ICP-Brasil do site do ITI.

Executado no on_starting do Gunicorn (gunicorn.conf.py) e também quando
o servidor Flask é iniciado diretamente via `python main.py`.

Não é fatal: se o download falhar, a validação local simplesmente não
terá raízes de confiança disponíveis e retornará erro informativo.
"""
import os
import urllib.request
import zipfile

CERTS_DIR = os.environ.get('CERTS_DIR', '/app/certs')
# URLs de fallback: a primeira que responder será usada.
# A URL antiga (CadeiasCompactadas.zip) foi descontinuada pelo ITI (~2025).
_ZIP_URLS = [
    'http://acraiz.icpbrasil.gov.br/credenciadas/CertificadosAC-ICP-Brasil/ACcompactado.zip',
    'https://acraiz.icpbrasil.gov.br/credenciadas/CertificadosAC-ICP-Brasil/ACcompactado.zip',
]
_EXTS     = ('.cer', '.crt', '.pem')


def _count_certs(directory: str) -> int:
    total = 0
    for _, _, files in os.walk(directory):
        total += sum(1 for f in files if f.lower().endswith(_EXTS))
    return total


def download_trust_anchors(force: bool = False) -> bool:
    """
    Baixa e extrai as cadeias ICP-Brasil.
    Retorna True em sucesso, False em falha.
    Não levanta exceção — uso seguro em hooks de inicialização.
    """
    try:
        if not force and os.path.exists(CERTS_DIR) and _count_certs(CERTS_DIR) > 0:
            n = _count_certs(CERTS_DIR)
            print(f"[certs] {n} certificado(s) ICP-Brasil já presentes em {CERTS_DIR}. Skipping download.")
            return True

        os.makedirs(CERTS_DIR, exist_ok=True)
        zip_path = os.path.join(CERTS_DIR, '_cadeias.zip')

        downloaded = False
        for url in _ZIP_URLS:
            try:
                print(f"[certs] Tentando baixar cadeias ICP-Brasil de {url} ...")
                urllib.request.urlretrieve(url, zip_path)
                downloaded = True
                print(f"[certs] Download concluído com sucesso de {url}")
                break
            except Exception as e:
                print(f"[certs] Falha em {url}: {e}")
                continue

        if not downloaded:
            print("[certs] AVISO: Nenhuma URL de cadeias ICP-Brasil respondeu com sucesso.")
            print("[certs] A validação criptográfica local estará indisponível nesta sessão.")
            return False

        print("[certs] Extraindo...")
        with zipfile.ZipFile(zip_path, 'r') as zf:
            zf.extractall(CERTS_DIR)
        os.remove(zip_path)

        n = _count_certs(CERTS_DIR)
        print(f"[certs] Concluído: {n} certificado(s) ICP-Brasil disponíveis em {CERTS_DIR}.")
        return True

    except Exception as exc:
        print(f"[certs] AVISO: Erro inesperado ao baixar cadeias ICP-Brasil: {exc}")
        print("[certs] A validação criptográfica local estará indisponível nesta sessão.")
        return False


if __name__ == '__main__':
    download_trust_anchors(force=True)
