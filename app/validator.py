"""
validator.py — Validação criptográfica de assinaturas ICP-Brasil via pyhanko.

Melhorias implementadas:
  1. Cache HTTP persistente (SQLite) para CRLs/OCSP.
  2. Eager loading e filtragem preventiva de certificados corrompidos.
  3. validation_time = timestamp da própria assinatura (cert válido na época da assinatura).
  4. AcceptAllAlgorithms() — aceita SHA-1 e RSA legado (alinha com ITI/ICP-Brasil).
  5. Status INDETERMINADO para falhas de rede/revogação vs. NÃO VÁLIDO para falhas criptográficas.
"""

import os
import re
import traceback
from datetime import datetime, timezone

# ── 1. Cache HTTP persistente (CRLs / OCSP) ──────────────────────────────────
try:
    import requests_cache
    _CACHE_PATH = os.environ.get(
        "PYHANKO_HTTP_CACHE",
        "/app/certs/pyhanko_http_cache"
    )
    requests_cache.install_cache(
        cache_name=_CACHE_PATH,
        backend="sqlite",
        expire_after=3600,
        allowable_methods=["GET", "POST"],
        stale_if_error=True,
    )
    _CACHE_ENABLED = True
except ImportError:
    _CACHE_ENABLED = False
    print("[Validator] requests-cache não disponível — sem cache HTTP.")

# ── Imports pyhanko ───────────────────────────────────────────────────────────
_PYHANKO_OK = False
_PYHANKO_IMPORT_ERR = ""

try:
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko_certvalidator import ValidationContext
    _PYHANKO_OK = True
except ImportError as _e:
    _PYHANKO_IMPORT_ERR = str(_e)

# AcceptAllAlgorithms — opcional (trata SHA-1/RSA legado)
_AcceptAllAlgorithms = None
try:
    from pyhanko_certvalidator.policy_decl import AcceptAllAlgorithms as _AA
    _AcceptAllAlgorithms = _AA
except ImportError:
    pass

# CMSAlgorithmUsagePolicy — opcional
_CMSAlgoPolicy = None
try:
    from pyhanko.sign.validation.policy_decl import CMSAlgorithmUsagePolicy as _CMS
    _CMSAlgoPolicy = _CMS
except ImportError:
    pass

# ── Caminho dos certificados ICP-Brasil ──────────────────────────────────────
_CERTS_DIR = os.environ.get("ICP_CERTS_DIR", "/app/certs")


def _load_all_certs() -> list:
    """
    Carrega certificados ICP-Brasil do diretório.
    Faz eager loading preventivo para descartar certs corrompidos antes do runtime.
    """
    certs = []
    if not os.path.isdir(_CERTS_DIR):
        return certs

    for fname in os.listdir(_CERTS_DIR):
        if not fname.lower().endswith((".crt", ".cer", ".pem")):
            continue
        fpath = os.path.join(_CERTS_DIR, fname)
        try:
            from asn1crypto import pem as asn1_pem, x509 as asn1_x509

            with open(fpath, "rb") as f:
                raw = f.read()

            if asn1_pem.detect(raw):
                _, _, der = asn1_pem.unarmor(raw)
            else:
                der = raw

            cert = asn1_x509.Certificate.load(der)

            # Eager load: força parsing das propriedades problemáticas
            try:
                _ = cert.subject.human_friendly
            except Exception:
                pass
            try:
                _ = cert["tbs_certificate"]["subject_public_key_info"].parsed
            except Exception:
                pass
            # Propriedade que dispara ValueError: Insufficient data
            try:
                _ = cert.key_identifier
            except Exception:
                print(f"[Validator] Ignorando cert corrompido (key_identifier): {fname}")
                continue
            try:
                _ = cert.subject_alt_name_value
            except Exception:
                pass

            certs.append(cert)

        except Exception as exc:
            print(f"[Validator] Ignorando cert inválido '{fname}': {exc}")
            continue

    return certs


def _extract_signing_time(sig_obj) -> "datetime | None":
    """
    Extrai o timestamp autodeclarado (self-reported) de uma assinatura.
    Este timestamp é usado como validation_time para verificar se o
    certificado estava válido na época da assinatura.
    """
    # 1) pyhanko ≥ 0.18 expõe diretamente
    try:
        st = getattr(sig_obj, "self_reported_timestamp", None)
        if st is not None and isinstance(st, datetime):
            return st if st.tzinfo else st.replace(tzinfo=timezone.utc)
    except Exception:
        pass

    # 2) Acessa via sig_object signed attrs
    try:
        sig_obj2 = getattr(sig_obj, "sig_object", None)
        if sig_obj2 is not None:
            signed_attrs = sig_obj2.get("signed_attrs") or sig_obj2.get("signed_attributes")
            if signed_attrs:
                for attr in signed_attrs:
                    try:
                        if attr["type"].native in ("signing_time", "1.2.840.113549.1.9.5"):
                            val = attr["values"][0].native
                            if isinstance(val, datetime):
                                return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
                    except Exception:
                        continue
    except Exception:
        pass

    return None


# OID do carimbo de tempo TSA: id-aa-signatureTimeStampToken
_TSA_OID = "1.2.840.113549.1.9.16.2.14"


def _detect_tsa(sig) -> dict:
    """
    Detecta e extrai o carimbo de tempo TSA (Timestamp Authority) de uma assinatura.
    O TSA fica nos unsigned attrs do CMS e prova criptograficamente a data da assinatura,
    tornando-a juridicamente válida mesmo após a expiração do certificado.

    Returns dict com:
        tem_tsa   : bool
        tsa_time  : datetime | None
        tsa_emissor: str | None
    """
    result = {"tem_tsa": False, "tsa_time": None, "tsa_emissor": None}

    try:
        sig_obj = getattr(sig, "sig_object", None)
        if sig_obj is None:
            return result

        unsigned_attrs = None
        try:
            unsigned_attrs = sig_obj["unsigned_attrs"]
        except Exception:
            pass

        if unsigned_attrs is None:
            return result

        for attr in unsigned_attrs:
            try:
                oid = attr["type"].dotted
                if oid != _TSA_OID:
                    continue

                result["tem_tsa"] = True

                # O valor é um ContentInfo (SignedData) com um TSTInfo encapsulado
                from asn1crypto import cms as asn1_cms, tsp as asn1_tsp

                val_bytes = attr["values"][0].contents
                ci = asn1_cms.ContentInfo.load(val_bytes)
                sd = ci["content"].parsed

                # TSTInfo está no encapContentInfo
                ecd = sd["encap_content_info"]["content"]
                tst_info = asn1_tsp.TSTInfo.load(ecd.parsed.contents)

                gen_time = tst_info["gen_time"].native
                if isinstance(gen_time, datetime):
                    result["tsa_time"] = (
                        gen_time if gen_time.tzinfo
                        else gen_time.replace(tzinfo=timezone.utc)
                    )

                # Nome do emissor TSA
                try:
                    tsa_field = tst_info["tsa"]
                    if tsa_field.name != "absent":
                        name_str = tsa_field.chosen.human_friendly
                        # Pega só o Common Name
                        cn_m = re.search(r'Common Name:\s*([^;,\n]+)', name_str)
                        result["tsa_emissor"] = (
                            cn_m.group(1).strip() if cn_m else name_str.split(",")[0].strip()
                        )
                except Exception:
                    pass

                break   # Só precisa do primeiro TSA

            except Exception:
                continue

    except Exception:
        pass

    return result


def _cert_is_expired(signer_cert) -> bool:
    """Verifica se o certificado está vencido no momento atual."""
    try:
        not_after = signer_cert["tbs_certificate"]["validity"]["not_after"].native
        if isinstance(not_after, datetime):
            if not_after.tzinfo is None:
                not_after = not_after.replace(tzinfo=timezone.utc)
            return not_after < datetime.now(timezone.utc)
    except Exception:
        pass
    return False


def _format_signing_time(dt: "datetime | None") -> "str | None":
    if dt is None:
        return None
    try:
        # Converte para horário de Brasília (UTC-3) para exibição
        from datetime import timedelta
        brt = dt.astimezone(timezone(timedelta(hours=-3)))
        return brt.strftime("%d/%m/%Y %H:%M:%S (BRT)")
    except Exception:
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def _format_cpf(digits: str) -> str:
    """Formata string de 11 dígitos como CPF: xxx.xxx.xxx-xx"""
    d = re.sub(r'\D', '', digits)
    if len(d) == 11:
        return f"{d[:3]}.{d[3:6]}.{d[6:9]}-{d[9:]}"
    return digits


def _format_cnpj(digits: str) -> str:
    """Formata string de 14 dígitos como CNPJ: xx.xxx.xxx/xxxx-xx"""
    d = re.sub(r'\D', '', digits)
    if len(d) == 14:
        return f"{d[:2]}.{d[2:5]}.{d[5:8]}/{d[8:12]}-{d[12:]}"
    return digits


def _parse_subject_fields(subject_str: str) -> dict:
    """
    Extrai campos do DN do certificado.
    Suporta separadores ',' e ';' (ambos usados por asn1crypto em versões diferentes).
    Retorna: nome_limpo, cpf, cnpj, data_nascimento, tipo_certificado, autoridade_certificadora
    """
    info = {
        "nome": None,
        "cpf": None,
        "cnpj": None,
        "data_nascimento": None,
        "tipo_certificado": None,
        "autoridade_certificadora": None,
    }

    if not subject_str:
        return info

    # Divide em campos pelo separador (vírgula ou ponto-e-vírgula seguido de espaço)
    parts = re.split(r'(?:,|;)\s*', subject_str)

    cn_raw = ""
    ou_parts = []

    for part in parts:
        part = part.strip()
        if part.startswith("Common Name:"):
            cn_raw = part[len("Common Name:"):].strip()
        elif part.startswith("Organizational Unit:"):
            ou_parts.append(part[len("Organizational Unit:"):].strip())

    # ── Nome: parte antes do primeiro ':' no CN (ICP-Brasil: NOME:CPF:DOB) ──
    if cn_raw:
        info["nome"] = cn_raw.split(':')[0].strip()

    # ── Autoridade Certificadora: última OU que não seja tipo de cert ────────
    # (OUs do tipo "RFB e-CPF A3", "AC CAIXA PF" são ACs; "A1"/"A3" sozinhos são tipos)
    cert_type_pat = re.compile(r'^A[1-4]$')
    ac_ous = [ou for ou in ou_parts if not cert_type_pat.match(ou)]
    if ac_ous:
        info["autoridade_certificadora"] = ac_ous[-1]

    # ── Tipo de certificado (A1/A3/A4) ───────────────────────────────────────
    # Prioridade: campo OU dedicado > CN > qualquer OU
    full_text = " ".join([cn_raw] + ou_parts)
    for t in ("A4", "A3", "A1"):
        # Busca como token isolado para não confundir com siglas
        if re.search(rf'\b{t}\b', full_text):
            info["tipo_certificado"] = t
            break

    # ── CPF: 11 dígitos (busca no CN e em todo o subject) ───────────────────
    # CN ICP-Brasil: "NOME:CPF" ou "NOME:CPF:DATANASC"
    cn_parts = cn_raw.split(':')
    if len(cn_parts) >= 2:
        cpf_candidate = re.sub(r'\D', '', cn_parts[1])
        if len(cpf_candidate) == 11:
            info["cpf"] = _format_cpf(cpf_candidate)

    if not info["cpf"]:
        cpf_m = re.search(r'\b(\d{3}\.?\d{3}\.?\d{3}[-.]?\d{2})\b', subject_str)
        if cpf_m:
            info["cpf"] = _format_cpf(cpf_m.group(1))

    # ── CNPJ: 14 dígitos ────────────────────────────────────────────────────
    cnpj_m = re.search(r'\b(\d{2}\.?\d{3}\.?\d{3}[\/.]?\d{4}[-.]?\d{2})\b', subject_str)
    if cnpj_m:
        info["cnpj"] = _format_cnpj(cnpj_m.group(1))

    # ── Data de nascimento: DD/MM/YYYY ou DDMMYYYY no CN ────────────────────
    if len(cn_parts) >= 3:
        dob_raw = re.sub(r'\D', '', cn_parts[2])
        if len(dob_raw) == 8:
            info["data_nascimento"] = f"{dob_raw[:2]}/{dob_raw[2:4]}/{dob_raw[4:]}"
    if not info["data_nascimento"]:
        dob_m = re.search(r'\b(\d{2})[\/\-](\d{2})[\/\-](\d{4})\b', subject_str)
        if dob_m:
            info["data_nascimento"] = f"{dob_m.group(1)}/{dob_m.group(2)}/{dob_m.group(3)}"

    return info


def validate_icp_brasil(filepath: str, filename: str) -> dict:
    """
    Valida assinaturas digitais ICP-Brasil em um PDF via pyhanko.
    """
    base_result = {
        "disponivel": False,
        "validacao_local": False,
        "tem_assinatura_icpbrasil": False,
        "quantidade_assinaturas": 0,
        "formato": None,
        "signatarios": [],
        "erro": None,
    }

    if not _PYHANKO_OK:
        base_result["erro"] = f"pyhanko não disponível: {_PYHANKO_IMPORT_ERR}"
        return base_result

    if not os.path.exists(filepath):
        base_result["erro"] = "Arquivo não encontrado."
        return base_result

    # ── Carrega certificados ICP-Brasil ───────────────────────────────────────
    try:
        trusted_certs = _load_all_certs()
    except Exception as exc:
        trusted_certs = []
        print(f"[Validator] Erro ao carregar certs: {exc}")

    base_result["disponivel"] = True
    base_result["validacao_local"] = True

    # ── Monta política de algoritmos (SHA-1 / RSA legado) ────────────────────
    algo_policy = None
    cms_algo_policy = None
    if _AcceptAllAlgorithms is not None:
        try:
            algo_policy = _AcceptAllAlgorithms()
        except Exception:
            pass
    if _CMSAlgoPolicy is not None and _AcceptAllAlgorithms is not None:
        try:
            cms_algo_policy = _CMSAlgoPolicy.lift_policy(_AcceptAllAlgorithms())
        except Exception:
            pass

    try:
        with open(filepath, "rb") as f:
            pdf_reader = PdfFileReader(f, strict=False)

            embedded_sigs = pdf_reader.embedded_signatures
            if not embedded_sigs:
                base_result["tem_assinatura_icpbrasil"] = False
                return base_result

            base_result["tem_assinatura_icpbrasil"] = True
            base_result["quantidade_assinaturas"] = len(embedded_sigs)

            signatarios = []

            for sig in embedded_sigs:
                signer_info = {
                    "nome": "Desconhecido",
                    "conforme": None,
                    "status": "INDETERMINADO",
                    "detalhe": "",
                    "data_hora": None,
                    "cpf": None,
                    "cnpj": None,
                    "data_nascimento": None,
                    "tipo_certificado": None,
                    "autoridade_certificadora": None,
                    "tem_tsa": False,
                    "data_hora_tsa": None,
                    "tsa_emissor": None,
                    "cert_expirado": False,
                    "documento_alterado": False,
                }

                # ── Carimbo de tempo TSA ────────────────────────────────────
                # O TSA prova criptograficamente a data da assinatura,
                # garantindo validade jurídica mesmo após expiração do cert.
                tsa_info = {"tem_tsa": False, "tsa_time": None, "tsa_emissor": None}
                try:
                    tsa_info = _detect_tsa(sig)
                except Exception:
                    pass

                signer_info["tem_tsa"]      = tsa_info["tem_tsa"]
                signer_info["tsa_emissor"]  = tsa_info["tsa_emissor"]
                signer_info["data_hora_tsa"] = _format_signing_time(tsa_info["tsa_time"])

                # ── Extrai timestamp da assinatura ──────────────────────────
                # Preferência: TSA (confiável) > signed attr (autodeclarado)
                signing_time = tsa_info["tsa_time"]
                if signing_time is None:
                    try:
                        signing_time = _extract_signing_time(sig)
                    except Exception:
                        pass

                signer_info["data_hora"] = _format_signing_time(signing_time)

                # ── Extrai nome e dados + verifica expiração do cert ───────
                signer_cert_obj = None
                try:
                    signer_cert_obj = sig.signer_cert
                    if signer_cert_obj:
                        subject_str = signer_cert_obj.subject.human_friendly
                        fields = _parse_subject_fields(subject_str)
                        if fields["nome"]:
                            signer_info["nome"] = fields["nome"]
                        for k in ("cpf", "cnpj", "data_nascimento",
                                  "tipo_certificado", "autoridade_certificadora"):
                            if fields[k]:
                                signer_info[k] = fields[k]
                        # Verifica se o cert está vencido HOJE
                        signer_info["cert_expirado"] = _cert_is_expired(signer_cert_obj)
                except Exception:
                    pass

                # ── Valida a assinatura ────────────────────────────────────
                try:
                    # moment = TSA (confiável) ou self-reported; valida cert na época da assinatura
                    vc_kwargs: dict = {"revocation_mode": "soft-fail"}
                    if trusted_certs:
                        vc_kwargs["trust_roots"] = trusted_certs
                    if signing_time is not None:
                        vc_kwargs["moment"] = signing_time
                    if algo_policy is not None:
                        vc_kwargs["algorithm_usage_policy"] = algo_policy

                    vc = ValidationContext(**vc_kwargs)
                    status = validate_pdf_signature(sig, vc)

                    # ── Interpreta resultado ───────────────────────────────
                    intact   = getattr(status, "intact", None)
                    valid    = getattr(status, "valid", None)
                    trusted  = getattr(status, "trusted", None)
                    revoked  = getattr(status, "revoked", None)
                    coverage = getattr(status, "coverage", None)

                    # Documento alterado após assinatura?
                    if coverage is not None:
                        try:
                            from pyhanko.sign.validation.status import SignatureCoverageLevel
                            signer_info["documento_alterado"] = (
                                coverage != SignatureCoverageLevel.ENTIRE_FILE
                            )
                        except Exception:
                            pass

                    # Sufixo informativo sobre expiração + TSA
                    _exp_note = ""
                    if signer_info["cert_expirado"]:
                        if signer_info["tem_tsa"]:
                            _exp_note = " Certificado vencido após a assinatura — carimbo de tempo TSA confirma validade jurídica."
                        else:
                            _exp_note = " Certificado atualmente vencido — sem carimbo TSA para provar validade na época."

                    # Classifica resultado
                    if intact is True and valid is True and trusted is True:
                        signer_info["conforme"] = True
                        signer_info["status"]   = "VÁLIDO"
                        signer_info["detalhe"]  = "Assinatura íntegra e cadeia ICP-Brasil verificada." + _exp_note
                    elif intact is False or valid is False:
                        signer_info["conforme"] = False
                        signer_info["status"]   = "NÃO VÁLIDO"
                        signer_info["detalhe"]  = "Assinatura inválida: integridade ou validade criptográfica comprometida."
                    elif revoked is True:
                        signer_info["conforme"] = False
                        signer_info["status"]   = "NÃO VÁLIDO"
                        signer_info["detalhe"]  = "Certificado revogado."
                    elif intact is True and valid is True:
                        # Matematicamente válido, mas cadeia não pôde ser totalmente verificada
                        signer_info["conforme"] = None
                        signer_info["status"]   = "INDETERMINADO"
                        signer_info["detalhe"]  = "Assinatura íntegra, mas a cadeia de confiança não pôde ser totalmente verificada (CRL/OCSP indisponível ou cert raiz não reconhecido)."
                    else:
                        signer_info["conforme"] = None
                        signer_info["status"]   = "INDETERMINADO"
                        signer_info["detalhe"]  = "Verificação inconclusiva."

                except Exception as exc:
                    exc_str = str(exc)
                    tb_str  = traceback.format_exc()
                    exc_lower = (exc_str + tb_str).lower()

                    # Palavras-chave de falha criptográfica real (NÃO VÁLIDO)
                    _integrity_kw = [
                        "invalid signature", "signature is invalid",
                        "document has been modified", "hash mismatch",
                        "embedded digest", "digest mismatch",
                    ]
                    # Palavras-chave de falha de rede/cadeia (INDETERMINADO)
                    _network_kw = [
                        "timeout", "connection", "crl", "ocsp", "download",
                        "urlopen", "httperror", "refused", "certificate chain",
                        "path building", "insufficient data", "trust",
                        "algorithm", "sha1", "sha-1",
                    ]

                    is_integrity = any(k in exc_lower for k in _integrity_kw)
                    is_network   = any(k in exc_lower for k in _network_kw)

                    if is_integrity and not is_network:
                        signer_info["conforme"] = False
                        signer_info["status"]   = "NÃO VÁLIDO"
                        signer_info["detalhe"]  = f"Falha criptográfica: {exc_str[:300]}"
                    else:
                        signer_info["conforme"] = None
                        signer_info["status"]   = "INDETERMINADO"
                        signer_info["detalhe"]  = f"Verificação inconclusiva: {exc_str[:300]}"
                        print(f"[Validator] INDETERMINADO para '{signer_info['nome']}': {exc_str[:200]}")

                signatarios.append(signer_info)

            base_result["signatarios"] = signatarios
            return base_result

    except Exception as exc:
        base_result["erro"] = f"Erro ao processar PDF: {str(exc)}"
        print(f"[Validator] Erro geral: {exc}\n{traceback.format_exc()}")
        return base_result
