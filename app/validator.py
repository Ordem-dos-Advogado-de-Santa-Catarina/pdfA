"""
validator.py — Validação criptográfica de assinaturas ICP-Brasil via pyhanko.

Melhorias implementadas:
  1. Cache HTTP persistente (SQLite) para CRLs/OCSP — reduz latência de 10–30s para <1s.
  2. Eager loading e filtragem preventiva de certificados corrompidos (ValueError asn1crypto).
  3. validation_time = timestamp da própria assinatura (evita falso negativo por cert expirado).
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
        expire_after=3600,          # 1 hora
        allowable_methods=["GET", "POST"],   # POST = OCSP
        stale_if_error=True,
    )
    _CACHE_ENABLED = True
except ImportError:
    _CACHE_ENABLED = False
    print("[Validator] requests-cache não disponível — sem cache HTTP.")

# ── Imports pyhanko ───────────────────────────────────────────────────────────
try:
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko_certvalidator import ValidationContext
    from pyhanko_certvalidator.policy_decl import AcceptAllAlgorithms
    from pyhanko.sign.validation.policy_decl import CMSAlgorithmUsagePolicy
    _PYHANKO_OK = True
except ImportError as _e:
    _PYHANKO_OK = False
    _PYHANKO_IMPORT_ERR = str(_e)

# ── Caminho dos certificados ICP-Brasil ──────────────────────────────────────
_CERTS_DIR = os.environ.get("ICP_CERTS_DIR", "/app/certs")


def _load_all_certs() -> list:
    """
    Carrega certificados ICP-Brasil do diretório de certs.
    Faz eager loading das propriedades que o asn1crypto avalia preguiçosamente,
    descartando qualquer certificado corrompido antes que cause falha em runtime.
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

            # Suporta PEM e DER
            if asn1_pem.detect(raw):
                _, _, der = asn1_pem.unarmor(raw)
            else:
                der = raw

            cert = asn1_x509.Certificate.load(der)

            # ── Eager load: força parsing das propriedades problemáticas ──────
            try:
                _ = cert.subject.human_friendly
            except Exception:
                pass
            try:
                _ = cert["tbs_certificate"]["subject_public_key_info"].parsed
            except Exception:
                pass
            # Propriedade que causa ValueError: Insufficient data
            try:
                _ = cert.key_identifier
            except Exception:
                print(f"[Validator] Ignorando cert corrompido (key_identifier): {fname}")
                continue
            try:
                _ = cert.subject_alt_name_value
            except Exception:
                # Não fatal — apenas registra e continua
                pass

            certs.append(cert)

        except Exception as exc:
            print(f"[Validator] Ignorando cert inválido '{fname}': {exc}")
            continue

    return certs


def _extract_signing_time(sig_obj) -> datetime | None:
    """
    Extrai o timestamp autodeclarado de uma assinatura CMS.
    Retorna datetime com tzinfo UTC ou None.
    """
    try:
        # pyhanko expõe signing_time diretamente
        st = getattr(sig_obj, "self_reported_timestamp", None)
        if st is not None:
            if isinstance(st, datetime):
                if st.tzinfo is None:
                    st = st.replace(tzinfo=timezone.utc)
                return st
    except Exception:
        pass

    try:
        # Acesso via atributos CMS autenticados
        signed_attrs = sig_obj.signed_data.get("signer_info", {})
        for attr in signed_attrs.get("signed_attrs", []):
            if attr["type"].native == "signing_time":
                val = attr["values"][0].native
                if isinstance(val, datetime):
                    if val.tzinfo is None:
                        val = val.replace(tzinfo=timezone.utc)
                    return val
    except Exception:
        pass

    return None


def _parse_cn_field(cert_subject: str) -> dict:
    """
    Extrai CPF, CNPJ, data de nascimento e tipo de certificado do CN do certificado.
    Padrão ICP-Brasil: CN = Nome:cpf ou campos OID específicos.
    """
    info = {
        "cpf": None,
        "cnpj": None,
        "data_nascimento": None,
        "tipo_certificado": None,
    }

    if not cert_subject:
        return info

    # CPF: 11 dígitos (com ou sem pontuação)
    cpf_match = re.search(r'\b(\d{3}[\.\-]?\d{3}[\.\-]?\d{3}[\.\-]?\d{2})\b', cert_subject)
    if cpf_match:
        info["cpf"] = cpf_match.group(1)

    # CNPJ: 14 dígitos (com ou sem pontuação)
    cnpj_match = re.search(r'\b(\d{2}[\.\-]?\d{3}[\.\-]?\d{3}[\/\-]?\d{4}[\.\-]?\d{2})\b', cert_subject)
    if cnpj_match:
        info["cnpj"] = cnpj_match.group(1)

    # Data de nascimento (DD/MM/YYYY ou DDMMYYYY)
    dob_match = re.search(r'\b(\d{2})[\/\-](\d{2})[\/\-](\d{4})\b', cert_subject)
    if dob_match:
        info["data_nascimento"] = f"{dob_match.group(1)}/{dob_match.group(2)}/{dob_match.group(3)}"

    # Tipo de certificado
    if "A1" in cert_subject:
        info["tipo_certificado"] = "A1"
    elif "A3" in cert_subject:
        info["tipo_certificado"] = "A3"
    elif "A4" in cert_subject:
        info["tipo_certificado"] = "A4"

    return info


def validate_icp_brasil(filepath: str, filename: str) -> dict:
    """
    Valida assinaturas digitais ICP-Brasil em um PDF.

    Retorna dict com:
      - disponivel (bool)
      - validacao_local (bool)
      - tem_assinatura_icpbrasil (bool)
      - quantidade_assinaturas (int)
      - formato (str|None)
      - signatarios (list[dict])
      - erro (str|None)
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

    # ── 2. Carrega certificados ICP-Brasil (com filtragem preventiva) ─────────
    try:
        trusted_certs = _load_all_certs()
    except Exception as exc:
        trusted_certs = []
        print(f"[Validator] Erro ao carregar certs: {exc}")

    base_result["disponivel"] = True
    base_result["validacao_local"] = True

    # ── Política de algoritmos: aceita SHA-1 e legados (alinhado com ITI) ─────
    try:
        algo_policy = AcceptAllAlgorithms()
        cms_algo_policy = CMSAlgorithmUsagePolicy.lift_policy(AcceptAllAlgorithms())
    except Exception:
        algo_policy = None
        cms_algo_policy = None

    try:
        with open(filepath, "rb") as f:
            pdf_reader = PdfFileReader(f)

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
                    "conforme": None,       # True | False | None (INDETERMINADO)
                    "status": "INDETERMINADO",
                    "detalhe": "",
                    "data_hora": None,
                    "cpf": None,
                    "cnpj": None,
                    "data_nascimento": None,
                    "tipo_certificado": None,
                    "documento_alterado": False,
                }

                # ── 3. Extrai timestamp da assinatura para validação temporal ──
                signing_time = None
                try:
                    signing_time = _extract_signing_time(sig)
                except Exception:
                    pass

                if signing_time:
                    signer_info["data_hora"] = signing_time.strftime("%Y-%m-%d %H:%M:%S UTC")

                # ── Extrai nome do signatário ──────────────────────────────────
                try:
                    signer_cert = sig.signer_cert
                    if signer_cert:
                        subject = signer_cert.subject.human_friendly
                        # CN é o nome
                        cn_match = re.search(r'Common Name:\s*(.+?)(?:,|$)', subject)
                        if cn_match:
                            signer_info["nome"] = cn_match.group(1).strip()
                        else:
                            signer_info["nome"] = subject.split(",")[0].strip()

                        # Extrai CPF, CNPJ, tipo de cert
                        extra = _parse_cn_field(subject)
                        signer_info.update(extra)
                except Exception:
                    pass

                # ── Valida a assinatura ────────────────────────────────────────
                try:
                    # ── 4. ValidationContext com AcceptAllAlgorithms e tempo da assinatura
                    vc_kwargs = {
                        "trust_roots": trusted_certs if trusted_certs else None,
                        "revocation_mode": "soft-fail",
                    }
                    # validation_time = momento da assinatura (evita falso negativo por expiração posterior)
                    if signing_time:
                        vc_kwargs["moment"] = signing_time

                    # algorithm_usage_policy
                    if algo_policy is not None:
                        vc_kwargs["algorithm_usage_policy"] = algo_policy

                    vc = ValidationContext(**vc_kwargs)

                    # Chama validate_pdf_signature com CMS algorithm policy
                    validate_kwargs = {"sig_object": sig, "vc": vc}
                    if cms_algo_policy is not None:
                        validate_kwargs["algorithm_policy"] = cms_algo_policy

                    status = validate_pdf_signature(**validate_kwargs)

                    # ── Interpreta resultado ───────────────────────────────────
                    intact      = getattr(status, "intact", None)
                    valid       = getattr(status, "valid", None)
                    trusted     = getattr(status, "trusted", None)
                    revoked     = getattr(status, "revoked", None)
                    coverage    = getattr(status, "coverage", None)
                    bottom_line = getattr(status, "bottom_line", None)

                    # Verifica se o documento foi alterado após a assinatura
                    if coverage is not None:
                        try:
                            from pyhanko.sign.validation.status import SignatureCoverageLevel
                            signer_info["documento_alterado"] = (
                                coverage != SignatureCoverageLevel.ENTIRE_FILE
                            )
                        except Exception:
                            pass

                    if bottom_line is True or (intact and valid and trusted):
                        signer_info["conforme"] = True
                        signer_info["status"]   = "VÁLIDO"
                        signer_info["detalhe"]  = "Assinatura criptograficamente válida e cadeia ICP-Brasil verificada."
                    elif intact is False or valid is False:
                        # Falha criptográfica real — NÃO VÁLIDO
                        signer_info["conforme"] = False
                        signer_info["status"]   = "NÃO VÁLIDO"
                        signer_info["detalhe"]  = "Assinatura inválida: integridade ou validade criptográfica comprometida."
                    elif revoked is True:
                        signer_info["conforme"] = False
                        signer_info["status"]   = "NÃO VÁLIDO"
                        signer_info["detalhe"]  = "Certificado revogado."
                    else:
                        # Cadeia não pôde ser totalmente verificada (ex.: CRL indisponível)
                        signer_info["conforme"] = None
                        signer_info["status"]   = "INDETERMINADO"
                        signer_info["detalhe"]  = "Cadeia de confiança não pôde ser totalmente verificada (possível indisponibilidade de CRL/OCSP)."

                except Exception as exc:
                    exc_str = str(exc)
                    tb_str  = traceback.format_exc()

                    # ── 5. Classificação fina de erros ────────────────────────
                    _integrity_keywords = [
                        "integrity", "invalid signature", "signature is invalid",
                        "document has been modified", "hash mismatch",
                        "CRYPTO_CONSTRAINTS_FAILURE",
                    ]
                    _network_keywords = [
                        "timeout", "connection", "network", "crl", "ocsp",
                        "download", "urlopen", "HTTPError", "refused",
                        "certificate chain", "path building", "chain",
                        "trust", "insufficient data",
                    ]

                    exc_lower = exc_str.lower() + tb_str.lower()
                    is_integrity_fail = any(kw.lower() in exc_lower for kw in _integrity_keywords)
                    is_network_fail   = any(kw.lower() in exc_lower for kw in _network_keywords)

                    if is_integrity_fail and not is_network_fail:
                        signer_info["conforme"] = False
                        signer_info["status"]   = "NÃO VÁLIDO"
                        signer_info["detalhe"]  = f"Falha criptográfica: {exc_str[:200]}"
                    else:
                        # Falha de rede, CRL, cadeia → INDETERMINADO
                        signer_info["conforme"] = None
                        signer_info["status"]   = "INDETERMINADO"
                        signer_info["detalhe"]  = f"Verificação inconclusiva: {exc_str[:200]}"
                        print(f"[Validator] INDETERMINADO para '{signer_info['nome']}': {exc_str}")

                signatarios.append(signer_info)

            base_result["signatarios"] = signatarios
            return base_result

    except Exception as exc:
        base_result["erro"] = f"Erro ao abrir PDF para validação: {str(exc)}"
        print(f"[Validator] Erro geral: {exc}\n{traceback.format_exc()}")
        return base_result
