import re
import os
from pypdf import PdfReader


def parse_pdf_date(date_str: str) -> str:
    if not date_str:
        return "Desconhecida"
    if date_str.startswith("D:"):
        date_str = date_str[2:]
    match = re.match(r'^(\d{4})(\d{2})(\d{2})(\d{2})?(\d{2})?(\d{2})?', date_str)
    if match:
        year, month, day, hour, minute, second = match.groups()
        formatted = f"{year}-{month}-{day}"
        if hour and minute:
            formatted += f" {hour}:{minute}"
            if second:
                formatted += f":{second}"
        return formatted
    return date_str


def extract_pdfa_profile(verapdf_stdout: str) -> str | None:
    """
    Extrai o perfil PDF/A do output texto do veraPDF.
    Retorna string como 'PDF/A-1b', 'PDF/A-2a', 'PDF/A-3b', 'PDF/A-4', etc.
    Retorna None se não encontrado.
    """
    if not verapdf_stdout:
        return None

    # Padrão 1: "PDF/A-1b", "PDF/A-2a", "PDF/A-4" (formato mais comum)
    m = re.search(r'PDF/A[-\s]?(\d+)([a-zA-Z]?)', verapdf_stdout, re.IGNORECASE)
    if m:
        num   = m.group(1)
        level = m.group(2).lower() if m.group(2) else ''
        return f"PDF/A-{num}{level}"

    # Padrão 2: "PDFA_1_B" (versão legacy do veraPDF)
    m = re.search(r'PDFA_(\d+)_([A-Za-z])', verapdf_stdout, re.IGNORECASE)
    if m:
        return f"PDF/A-{m.group(1)}{m.group(2).lower()}"

    # Padrão 3: "pdfa-1-b" (formato com hífens)
    m = re.search(r'pdfa-(\d+)-([a-z])', verapdf_stdout, re.IGNORECASE)
    if m:
        return f"PDF/A-{m.group(1)}{m.group(2).lower()}"

    # Padrão 4: apenas o número de parte: "Part: 1, Level: b"
    m = re.search(r'[Pp]art[:\s]+(\d+)[,;\s]+[Ll]evel[:\s]+([a-zA-Z])', verapdf_stdout)
    if m:
        return f"PDF/A-{m.group(1)}{m.group(2).lower()}"

    return None


def extract_pdf_metadata(filepath: str) -> dict:
    metadata = {
        "versao_pdf": "Desconhecida",
        "ultima_modificacao": "Desconhecida",
        "modificado_por": "Desconhecido",
        "num_versoes": 1,
        "tem_assinatura": False,
        "assinaturas": []
    }

    if not os.path.exists(filepath):
        return metadata

    # Conta revisões pelo número de marcadores %%EOF
    try:
        with open(filepath, 'rb') as f:
            content = f.read()
        eof_count = content.count(b'%%EOF')
        if eof_count > 0:
            metadata["num_versoes"] = eof_count
    except Exception as e:
        print(f"[Parser] Erro ao contar revisões: {e}")

    try:
        reader = PdfReader(filepath)

        header = reader.pdf_header
        if header and header.startswith("%PDF-"):
            metadata["versao_pdf"] = header.replace("%PDF-", "").strip()

        meta = reader.metadata
        if meta:
            author = meta.author or meta.get("/Author") or meta.get("/LastModifiedBy")
            if author:
                metadata["modificado_por"] = str(author).strip()

            mod_date = meta.modification_date or meta.get("/ModDate")
            if mod_date:
                if hasattr(mod_date, "strftime"):
                    metadata["ultima_modificacao"] = mod_date.strftime("%Y-%m-%d %H:%M:%S")
                else:
                    metadata["ultima_modificacao"] = parse_pdf_date(str(mod_date))

        # Assinaturas digitais
        fields = reader.get_fields()
        if fields:
            for field_name, field_data in fields.items():
                if field_data.get('/FT') == '/Sig':
                    v = field_data.get('/V')
                    if v:
                        metadata["tem_assinatura"] = True
                        signer    = v.get('/Name') or v.get('/CN') or "Assinatura Desconhecida"
                        sig_time  = v.get('/M')
                        clean_time = ""
                        if sig_time:
                            if hasattr(sig_time, "strftime"):
                                clean_time = sig_time.strftime("%Y-%m-%d %H:%M:%S")
                            else:
                                clean_time = parse_pdf_date(str(sig_time))
                        sig_info = str(signer)
                        if clean_time:
                            sig_info += f" ({clean_time})"
                        metadata["assinaturas"].append(sig_info)

    except Exception as e:
        print(f"[Parser] Erro ao extrair metadados via pypdf: {e}")

    return metadata


def parse_verapdf_output(verapdf_stdout: str, filepath: str, filename: str) -> dict:
    is_compliant = False
    if "PASS" in verapdf_stdout:
        is_compliant = True
    elif "compliant=\"true\"" in verapdf_stdout or "isCompliant: true" in verapdf_stdout:
        is_compliant = True

    # Perfil PDF/A detectado
    pdfa_profile = extract_pdfa_profile(verapdf_stdout)

    metadata = extract_pdf_metadata(filepath)

    return {
        "nome": filename,
        "pdf_a": is_compliant,
        "pdfa_perfil": pdfa_profile,          # ex: "PDF/A-1b", "PDF/A-2a", None
        "versao_pdf": metadata["versao_pdf"],
        "ultima_modificacao": metadata["ultima_modificacao"],
        "modificado_por": metadata["modificado_por"],
        "num_versoes": metadata["num_versoes"],
        "tem_assinatura": metadata["tem_assinatura"],
        "assinaturas": metadata["assinaturas"]
    }
