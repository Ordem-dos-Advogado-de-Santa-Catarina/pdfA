"""
validator.py — Validação criptográfica local de assinaturas ICP-Brasil em PDFs.

Usa pyhanko + pyhanko-certvalidator com as cadeias de confiança baixadas
por boot_certs.py. Não depende de nenhuma API externa.
"""
import os

CERTS_DIR = os.environ.get('CERTS_DIR', '/app/certs')
_EXTS     = ('.cer', '.crt', '.pem')


# ─────────────────────────────────────────────────────────────────────────────
# Carrega certificados-raiz das cadeias ICP-Brasil em disco
# ─────────────────────────────────────────────────────────────────────────────

def load_all_trust_roots() -> list:
    roots = []
    if not os.path.exists(CERTS_DIR):
        return roots
    try:
        from pyhanko.keys import load_cert_from_pemder
    except ImportError:
        return roots

    for dirpath, _, files in os.walk(CERTS_DIR):
        for fname in files:
            if fname.lower().endswith(_EXTS):
                cert_path = os.path.join(dirpath, fname)
                try:
                    cert = load_cert_from_pemder(cert_path)
                    roots.append(cert)
                except Exception:
                    pass  # Arquivo inválido — ignora silenciosamente
    return roots


# ─────────────────────────────────────────────────────────────────────────────
# Parsing dos OIDs ICP-Brasil (norma DOC-ICP-04.01)
# ─────────────────────────────────────────────────────────────────────────────

def parse_icp_brasil_oids(asn1_cert) -> dict:
    """
    Extrai CPF, CNPJ e tipo de certificado dos OIDs ICP-Brasil no SAN.
    asn1_cert: asn1crypto.x509.Certificate (vindo diretamente do pyhanko)
    """
    meta = {
        "tipo_certificado": None,
        "cpf":              None,
        "cnpj":             None,
        "data_nascimento":  None,
    }
    try:
        san = asn1_cert.subject_alt_name_value
        if not san:
            return meta
        for name in san:
            if name.name != 'other_name':
                continue
            type_id = name.value['type_id'].native
            val     = name.value['value'].native
            if not isinstance(val, str):
                continue

            # OID 2.16.76.1.3.1 — e-CPF / Pessoa Física
            if type_id == '2.16.76.1.3.1' and len(val) >= 19:
                meta["tipo_certificado"] = "e-CPF (Pessoa Física)"
                meta["data_nascimento"]  = f"{val[0:2]}/{val[2:4]}/{val[4:8]}"
                meta["cpf"]              = val[8:19]

            # OID 2.16.76.1.3.3 — e-CNPJ / Pessoa Jurídica
            elif type_id == '2.16.76.1.3.3' and len(val) >= 14:
                meta["tipo_certificado"] = "e-CNPJ (Pessoa Jurídica)"
                meta["cnpj"]             = val[0:14]

    except Exception as exc:
        print(f"[validator] Aviso ao ler OIDs ICP-Brasil: {exc}")

    return meta


# ─────────────────────────────────────────────────────────────────────────────
# Função principal — chamada por main.py
# ─────────────────────────────────────────────────────────────────────────────

def validate_icp_brasil(pdf_path: str, original_filename: str) -> dict:
    """
    Valida criptograficamente as assinaturas digitais do PDF usando as cadeias
    ICP-Brasil baixadas por boot_certs.py. Sem chamadas a APIs externas.

    Retorna um dicionário compatível com o formato esperado pelo frontend
    (mesmo schema do antigo verify_iti_signature).
    """
    result = {
        "disponivel":            False,
        "erro":                  None,
        "tem_assinatura_icpbrasil": False,
        "quantidade_assinaturas":   0,
        "formato":               None,
        "signatarios":           [],
        "conformidades":         [],
        "nao_conformidades":     [],
        "validacao_local":       True,   # Flag para o frontend saber que é local
    }

    # ── Verifica dependências ─────────────────────────────────────────────────
    try:
        from pyhanko.sign.validation import validate_pdf_signature
        from pyhanko.pdf_utils.reader import PdfFileReader
        from pyhanko_certvalidator import ValidationContext
    except ImportError:
        result["erro"] = (
            "pyhanko não está instalado. "
            "Adicione pyhanko e pyhanko-certvalidator ao requirements.txt e reconstrua a imagem."
        )
        return result

    # ── Verifica certificados ─────────────────────────────────────────────────
    trust_roots = load_all_trust_roots()
    if not trust_roots:
        result["erro"] = (
            "Certificados ICP-Brasil não encontrados em disco. "
            "Verifique se o container tem acesso à internet e reinicie-o para que "
            "os certificados sejam baixados automaticamente."
        )
        return result

    # ── Contexto de validação ─────────────────────────────────────────────────
    vc = ValidationContext(
        trust_roots=trust_roots,
        allow_fetching=True,          # Baixa LCRs/OCSP do SERPRO e Certisign
        revocation_mode="soft-fail"   # Não bloqueia se a LCR estiver indisponível
    )

    # ── Valida assinaturas (API pyhanko 0.21+) ───────────────────────────────
    try:
        with open(pdf_path, 'rb') as f:
            reader = PdfFileReader(f)
            embedded_sigs = list(reader.embedded_signatures)

            if not embedded_sigs:
                # PDF sem assinaturas digitais — não é erro
                result["disponivel"] = True
                return result

            sigs = []
            for emb_sig in embedded_sigs:
                try:
                    status = validate_pdf_signature(
                        emb_sig, signer_validation_context=vc
                    )
                    sigs.append(status)
                except Exception as sig_exc:
                    print(f"[validator] Aviso ao validar assinatura individual: {sig_exc}")
                    sigs.append(sig_exc)  # Preserva o erro para relatório

    except Exception as exc:
        msg = str(exc)
        if "no signatures" in msg.lower() or "no embed" in msg.lower():
            result["disponivel"] = True
            return result
        result["erro"] = f"Erro ao validar assinaturas: {msg}"
        return result

    result["disponivel"] = True

    if not sigs:
        return result  # PDF sem assinaturas digitais

    result["tem_assinatura_icpbrasil"] = True
    result["quantidade_assinaturas"]   = len(sigs)

    for emb_sig, sig_status in zip(embedded_sigs, sigs):
        try:
            # Se a validação individual falhou, sig_status é uma Exception
            if isinstance(sig_status, Exception):
                nome_err = "Assinatura desconhecida"
                cert_err = getattr(emb_sig, 'signer_cert', None)
                if cert_err is not None:
                    try:
                        subject_dict = cert_err.subject.native
                        if isinstance(subject_dict, dict) and "common_name" in subject_dict:
                            nome_err = subject_dict["common_name"]
                            if nome_err and ":" in nome_err:
                                nome_err = nome_err.split(":")[0]
                    except Exception:
                        pass

                result["signatarios"].append({
                    "nome":     nome_err,
                    "conforme": False,
                    "erro":     str(sig_status),
                })
                result["nao_conformidades"].append(nome_err)
                continue

            # Atributos seguros (podem variar entre versões do pyhanko)
            valido   = bool(getattr(sig_status, 'valid',   False))
            confiavel= bool(getattr(sig_status, 'trusted', False))
            intacto  = bool(getattr(sig_status, 'intact',  True))
            conforme = valido and confiavel and intacto

            cert     = getattr(sig_status, 'signing_cert', None)
            if cert is None:
                cert = getattr(emb_sig, 'signer_cert', None)

            dt       = getattr(sig_status, 'signer_reported_dt', None)

            # Nome da assinatura
            nome = "Assinatura desconhecida"
            if cert is not None:
                try:
                    subject_dict = cert.subject.native
                    if isinstance(subject_dict, dict) and "common_name" in subject_dict:
                        nome = subject_dict["common_name"]
                        if nome and ":" in nome:
                            nome = nome.split(":")[0]
                    else:
                        nome = str(cert.subject)
                except Exception:
                    pass

            # OIDs ICP-Brasil (CPF, CNPJ, tipo)
            oid_meta = {}
            if cert is not None:
                try:
                    oid_meta = parse_icp_brasil_oids(cert)
                except Exception:
                    pass

            # Formato da assinatura (PAdES / CAdES)
            if not result["formato"]:
                result["formato"] = "PAdES"  # PDFs quase sempre usam PAdES

            signatario: dict = {
                "nome":     nome,
                "conforme": conforme,
            }
            if oid_meta.get("cpf"):
                signatario["cpf"] = oid_meta["cpf"]
            if oid_meta.get("cnpj"):
                signatario["cnpj"] = oid_meta["cnpj"]
            if oid_meta.get("tipo_certificado"):
                signatario["tipo_certificado"] = oid_meta["tipo_certificado"]
            if oid_meta.get("data_nascimento"):
                signatario["data_nascimento"] = oid_meta["data_nascimento"]
            if dt:
                try:
                    signatario["data_hora"] = dt.isoformat()
                except Exception:
                    signatario["data_hora"] = str(dt)
            if not intacto:
                signatario["documento_alterado"] = True

            result["signatarios"].append(signatario)

            if conforme:
                result["conformidades"].append(nome)
            else:
                result["nao_conformidades"].append(nome)

        except Exception as exc:
            print(f"[validator] Aviso ao processar assinatura: {exc}")
            result["signatarios"].append({
                "nome":     "Erro ao ler assinatura",
                "conforme": False,
            })

    return result
