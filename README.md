<p align="center">
  <strong>PDF/A Validator</strong><br>
  <sub>Validador de conformidade PDF/A e assinaturas digitais ICP-Brasil</sub>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/Flask-3.0-000000?style=flat-square&logo=flask&logoColor=white" alt="Flask" />
  <img src="https://img.shields.io/badge/Java-17-ED8B00?style=flat-square&logo=openjdk&logoColor=white" alt="Java" />
  <img src="https://img.shields.io/badge/veraPDF-1.26-00498F?style=flat-square" alt="veraPDF" />
  <img src="https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker" />
  <img src="https://img.shields.io/badge/Gunicorn-22.0-499848?style=flat-square&logo=gunicorn&logoColor=white" alt="Gunicorn" />
  <img src="https://img.shields.io/badge/HTML5-E34F26?style=flat-square&logo=html5&logoColor=white" alt="HTML5" />
  <img src="https://img.shields.io/badge/CSS3-1572B6?style=flat-square&logo=css3&logoColor=white" alt="CSS3" />
  <img src="https://img.shields.io/badge/JavaScript-F7DF1E?style=flat-square&logo=javascript&logoColor=black" alt="JavaScript" />
</p>

---

## Sobre

Aplicacao web para validacao de documentos PDF em dois eixos:

- **Conformidade PDF/A** -- verifica se o arquivo atende ao padrao ISO 19005 (PDF/A-1 a PDF/A-4) utilizando o motor veraPDF.
- **Assinaturas digitais ICP-Brasil** -- valida criptograficamente as assinaturas embarcadas no documento contra as cadeias de confianca da Infraestrutura de Chaves Publicas Brasileira, sem dependencia de APIs externas.

Os resultados sao transmitidos em tempo real via NDJSON streaming, permitindo que a interface apresente cada etapa assim que concluida.

---

## Arquitetura

```
Cliente (Browser)
    |
    |  POST /validate  (multipart/form-data)
    |
    v
Flask + Gunicorn (porta 3155)
    |
    |--- ThreadPoolExecutor
    |       |
    |       |-- veraPDF (JVM)         -> conformidade PDF/A
    |       |-- pyhanko (Python)      -> assinaturas ICP-Brasil
    |
    |--- pypdf                        -> metadados do PDF
    |
    v
NDJSON stream (application/x-ndjson)
```

O backend executa as validacoes de PDF/A e de assinaturas em paralelo. Os metadados do documento sao extraidos e retornados imediatamente enquanto as tarefas mais pesadas ainda estao em andamento.

---

## Stack

| Camada        | Tecnologia                      | Finalidade                                    |
|---------------|----------------------------------|-----------------------------------------------|
| Runtime       | Docker / Alpine Linux           | Ambiente isolado e reprodutivel               |
| Backend       | Python 3.12 / Flask 3.0        | API REST e servico de arquivos estaticos      |
| WSGI          | Gunicorn 22.0 (gthread)        | Servidor de producao com workers e threads    |
| PDF/A         | veraPDF 1.26 (Java 17)         | Validacao ISO 19005                           |
| Assinaturas   | pyhanko 0.21 / certvalidator   | Validacao criptografica ICP-Brasil            |
| Metadados     | pypdf 4.2                      | Leitura de versao, autor e revisoes do PDF    |
| Certificados  | boot_certs.py                  | Download automatico das cadeias ICP-Brasil    |
| Frontend      | HTML5 / CSS3 / JavaScript      | Interface responsiva com dark mode            |

---

## Estrutura do projeto

```
pdfA/
  Dockerfile
  docker-compose.yml
  app/
    main.py              # Rotas Flask e orquestracao das tarefas
    validator.py          # Validacao criptografica ICP-Brasil (pyhanko)
    parser.py             # Extracao de metadados e parsing do veraPDF
    boot_certs.py         # Download das cadeias de confianca ICP-Brasil
    gunicorn.conf.py      # Configuracao de workers, threads e timeouts
    requirements.txt      # Dependencias Python
    static/
      index.html          # Interface do validador
      css/                # Folhas de estilo
      js/                 # Scripts do frontend
      images/             # Icones e assets visuais
```

---

## Execucao

### Pre-requisitos

- Docker e Docker Compose instalados.

### Subir o servico

```bash
docker-compose up --build -d
```

A aplicacao estara disponivel em `http://localhost:3155`.

### Parar o servico

```bash
docker-compose down
```

---

## Configuracao

Variaveis de ambiente configuraveis no `docker-compose.yml`:

| Variavel           | Padrao | Descricao                                  |
|--------------------|--------|---------------------------------------------|
| `MAX_UPLOAD_MB`    | 150    | Limite maximo de upload em megabytes       |
| `VERAPDF_TIMEOUT`  | 90     | Timeout do veraPDF em segundos             |
| `FLASK_ENV`        | production | Modo de execucao do Flask               |

---

## Fluxo de validacao

1. O usuario faz upload de um arquivo PDF pela interface web.
2. O backend valida o header do arquivo e salva temporariamente em `tmpfs`.
3. **Metadados** sao extraidos via pypdf e retornados imediatamente ao frontend.
4. Em paralelo:
   - **veraPDF** analisa a conformidade PDF/A do documento.
   - **pyhanko** valida as assinaturas digitais contra os certificados ICP-Brasil.
5. Cada resultado e transmitido ao frontend assim que disponivel via NDJSON.
6. O arquivo temporario e removido ao final do processamento.

---

## Licenca

Uso interno.
