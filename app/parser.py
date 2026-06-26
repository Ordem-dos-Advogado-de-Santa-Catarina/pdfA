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

    m = re.search(r'PDF/A[-\s]?(\d+)([a-zA-Z]?)', verapdf_stdout, re.IGNORECASE)
    if m:
        num   = m.group(1)
        level = m.group(2).lower() if m.group(2) else ''
        return f"PDF/A-{num}{level}"

    m = re.search(r'PDFA_(\d+)_([A-Za-z])', verapdf_stdout, re.IGNORECASE)
    if m:
        return f"PDF/A-{m.group(1)}{m.group(2).lower()}"

    m = re.search(r'pdfa-(\d+)-([a-z])', verapdf_stdout, re.IGNORECASE)
    if m:
        return f"PDF/A-{m.group(1)}{m.group(2).lower()}"

    m = re.search(r'[Pp]art[:\s]+(\d+)[,;\s]+[Ll]evel[:\s]+([a-zA-Z])', verapdf_stdout)
    if m:
        return f"PDF/A-{m.group(1)}{m.group(2).lower()}"

    return None


def extract_pdfa_from_xmp(filepath: str) -> dict:
    """
    Lê os metadados XMP do PDF para identificar a declaração de PDF/A.
    Extrai pdfaid:part e pdfaid:conformance do namespace
    http://www.aiim.org/pdfa/ns/id/

    Retorna dict com:
      - declarado (bool): True se a etiqueta PDF/A existe no XMP
      - perfil (str|None): ex. "PDF/A-1b", "PDF/A-2a" — None se não declarado
      - parte (str|None): "1", "2", "3", "4"
      - conformidade (str|None): "a", "b", "u"
    """
    result = {
        "declarado": False,
        "perfil": None,
        "parte": None,
        "conformidade": None,
    }

    if not os.path.exists(filepath):
        return result

    try:
        reader = PdfReader(filepath)
        xmp = reader.xmp_metadata
        if xmp is None:
            return result

        # Tenta acesso via pypdf XmpInformation
        parte = None
        conformidade = None

        # Namespace URI do PDF/A
        PDFA_NS = "http://www.aiim.org/pdfa/ns/id/"

        try:
            # pypdf expõe como dicionário de prefixes
            dc = xmp.dc_format  # testa se há XMP
        except Exception:
            pass

        # Tenta ler diretamente do XML bruto
        try:
            raw_xmp = xmp.get_element(
                "http://www.aiim.org/pdfa/ns/id/", "part"
            )
            if raw_xmp is not None:
                parte = str(raw_xmp).strip()
        except Exception:
            pass

        try:
            raw_conf = xmp.get_element(
                "http://www.aiim.org/pdfa/ns/id/", "conformance"
            )
            if raw_conf is not None:
                conformidade = str(raw_conf).strip().lower()
        except Exception:
            pass

        # Fallback: parsing regex no XML bruto
        if parte is None or conformidade is None:
            try:
                # Acessa o conteúdo XML bruto do XMP
                xmp_str = ""
                if hasattr(xmp, "_get_xml_element"):
                    xmp_str = str(xmp._get_xml_element())
                elif hasattr(xmp, "rdfRoot"):
                    xmp_str = str(xmp.rdfRoot)
                else:
                    # Lê diretamente do stream do PDF
                    reader2 = PdfReader(filepath)
                    catalog = reader2.trailer.get("/Root", {})
                    metadata_ref = catalog.get("/Metadata")
                    if metadata_ref:
                        metadata_obj = metadata_ref.get_object()
                        xmp_str = metadata_obj.get_data().decode("utf-8", errors="replace")

                if xmp_str:
                    if parte is None:
                        m = re.search(
                            r'pdfaid:part[>\s"\'=]+(\d+)',
                            xmp_str, re.IGNORECASE
                        )
                        if not m:
                            m = re.search(r'<pdfaid:part>(\d+)</pdfaid:part>', xmp_str)
                        if m:
                            parte = m.group(1).strip()

                    if conformidade is None:
                        m = re.search(
                            r'pdfaid:conformance[>\s"\'=]+([A-Za-z])',
                            xmp_str, re.IGNORECASE
                        )
                        if not m:
                            m = re.search(r'<pdfaid:conformance>([A-Za-z])</pdfaid:conformance>', xmp_str)
                        if m:
                            conformidade = m.group(1).strip().lower()
            except Exception:
                pass

        if parte:
            result["declarado"] = True
            result["parte"] = parte
            result["conformidade"] = conformidade or ""
            conf_label = conformidade.upper() if conformidade else ""
            result["perfil"] = f"PDF/A-{parte}{conf_label}" if conf_label else f"PDF/A-{parte}"

    except Exception as e:
        print(f"[Parser] Erro ao extrair XMP PDF/A: {e}")

    return result


def extract_pdf_metadata(filepath: str) -> dict:
    metadata = {
        "versao_pdf": "Desconhecida",
        "ultima_modificacao": "Desconhecida",
        "modificado_por": "Desconhecido",
        "num_versoes": 1,
        "tem_assinatura": False,
        "assinaturas": [],
        "pdfa_xmp": {
            "declarado": False,
            "perfil": None,
            "parte": None,
            "conformidade": None,
        }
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

    # Extrai XMP PDF/A
    try:
        metadata["pdfa_xmp"] = extract_pdfa_from_xmp(filepath)
    except Exception as e:
        print(f"[Parser] Erro ao extrair XMP PDF/A: {e}")

    return metadata


def parse_verapdf_output(verapdf_stdout: str, filepath: str, filename: str) -> dict:
    is_compliant = False
    if "PASS" in verapdf_stdout:
        is_compliant = True
    elif "compliant=\"true\"" in verapdf_stdout or "isCompliant: true" in verapdf_stdout:
        is_compliant = True

    pdfa_profile = extract_pdfa_profile(verapdf_stdout)
    metadata = extract_pdf_metadata(filepath)

    return {
        "nome": filename,
        "pdf_a": is_compliant,
        "pdfa_perfil": pdfa_profile,
        "versao_pdf": metadata["versao_pdf"],
        "ultima_modificacao": metadata["ultima_modificacao"],
        "modificado_por": metadata["modificado_por"],
        "num_versoes": metadata["num_versoes"],
        "tem_assinatura": metadata["tem_assinatura"],
        "assinaturas": metadata["assinaturas"]
    }
