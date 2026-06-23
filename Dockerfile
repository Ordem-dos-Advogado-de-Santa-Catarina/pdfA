FROM eclipse-temurin:17-jre-alpine

# Dependências de sistema para Python e para compilar extensões nativas do pyhanko
# IMPORTANTE: cargo/rustc são obrigatórios para compilar o 'cryptography' (dep do pyhanko)
RUN apk add --no-cache \
    python3 py3-pip python3-dev \
    curl unzip bash \
    gcc musl-dev libffi-dev openssl-dev \
    cargo rust

# Symlink python → python3
RUN ln -sf /usr/bin/python3 /usr/bin/python

# ── veraPDF Greenfield ────────────────────────────────────────────────────────
ARG VERAPDF_VERSION=1.26.2
RUN mkdir -p /tmp/verapdf-extracted && \
    curl -L "https://software.verapdf.org/releases/1.26/verapdf-greenfield-${VERAPDF_VERSION}-installer.zip" \
         -o /tmp/verapdf-installer.zip && \
    unzip /tmp/verapdf-installer.zip -d /tmp/verapdf-extracted && \
    echo '<?xml version="1.0" encoding="UTF-8" standalone="no"?>'                    > /tmp/auto-install.xml && \
    echo '<AutomatedInstallation langpack="eng">'                                   >> /tmp/auto-install.xml && \
    echo '    <com.izforge.izpack.panels.htmlhello.HTMLHelloPanel id="welcome"/>'   >> /tmp/auto-install.xml && \
    echo '    <com.izforge.izpack.panels.target.TargetPanel id="install_dir">'      >> /tmp/auto-install.xml && \
    echo '        <installpath>/opt/verapdf</installpath>'                          >> /tmp/auto-install.xml && \
    echo '    </com.izforge.izpack.panels.target.TargetPanel>'                      >> /tmp/auto-install.xml && \
    echo '    <com.izforge.izpack.panels.packs.PacksPanel id="sdk_pack_select">'    >> /tmp/auto-install.xml && \
    echo '        <pack index="0" name="veraPDF GUI" selected="true"/>'             >> /tmp/auto-install.xml && \
    echo '        <pack index="1" name="veraPDF Mac and *nix Scripts" selected="true"/>' >> /tmp/auto-install.xml && \
    echo '        <pack index="2" name="veraPDF Corpus and Validation model" selected="false"/>' >> /tmp/auto-install.xml && \
    echo '        <pack index="3" name="veraPDF Documentation" selected="false"/>'  >> /tmp/auto-install.xml && \
    echo '        <pack index="4" name="veraPDF Sample Plugins" selected="false"/>' >> /tmp/auto-install.xml && \
    echo '    </com.izforge.izpack.panels.packs.PacksPanel>'                        >> /tmp/auto-install.xml && \
    echo '    <com.izforge.izpack.panels.install.InstallPanel id="install"/>'       >> /tmp/auto-install.xml && \
    echo '    <com.izforge.izpack.panels.finish.FinishPanel id="finish"/>'          >> /tmp/auto-install.xml && \
    echo '</AutomatedInstallation>'                                                  >> /tmp/auto-install.xml && \
    java -jar /tmp/verapdf-extracted/verapdf-greenfield-${VERAPDF_VERSION}/verapdf-izpack-installer-${VERAPDF_VERSION}.jar \
         /tmp/auto-install.xml && \
    ln -sf /opt/verapdf/verapdf /usr/local/bin/verapdf && \
    rm -rf /tmp/verapdf-installer.zip /tmp/verapdf-extracted /tmp/auto-install.xml

# ── Dependências Python ───────────────────────────────────────────────────────
WORKDIR /app
COPY app/requirements.txt .

# --prefer-binary: usa wheels pré-compilados (musllinux) para cryptography/pyhanko
# evita compilação de Rust/C dentro do build, acelerando bastante.
RUN pip install --no-cache-dir --break-system-packages --prefer-binary -r requirements.txt

# Verificação: garante que o pyhanko foi instalado corretamente.
# Sem isso, uma falha silenciosa no build só apareceria em runtime.
RUN python -c "from pyhanko.sign.validation import validate_pdf_signature; from pyhanko.pdf_utils.reader import PdfFileReader; from pyhanko_certvalidator import ValidationContext; print('[OK] pyhanko instalado com sucesso')"

# ── Código da aplicação ───────────────────────────────────────────────────────
COPY app/ .

# ── Certificados ICP-Brasil (pré-aquecimento opcional no build) ───────────────
# Se o builder tiver acesso à internet, os certificados ficam embutidos na imagem.
# Caso falhe (sem rede no build), o container os baixa no primeiro startup.
RUN python boot_certs.py || echo "[certs] Aviso: download adiado para o startup do container."

EXPOSE 3155

# Inicia com Gunicorn (gunicorn.conf.py define bind, workers, threads, timeouts)
CMD ["gunicorn", "-c", "gunicorn.conf.py", "main:app"]
