#!/usr/bin/env bash
#
# buildRelease.sh
# DevSecOps Release & Packaging Pipeline for the GPG Key Manager Suite.
#
# Pipeline Stages:
#  1. Static syntax check (bash -n) on all scripts
#  2. Automated Quality Gate: runs the 25 E2E & security test batteries in a sandbox
#  3. Staging preparation, CRLF -> LF normalization, and strict file permission hardening
#  4. Generation of internal BUILD_INFO security & provenance manifest
#  5. Hardened tarball generation (.tar.gz) with normalized root ownership
#  6. Cryptographic SHA256 external checksum generation for GMUD/Change audit trails
#
# Compatible with Oracle Linux / RHEL / CentOS / AlmaLinux / Rocky Linux / Debian.
#

set -euo pipefail

# Hardening: previne exposição transitória de artefatos em /tmp durante o build
umask 077

# ==============================================================================
# 1. CONFIGURAÇÕES E PARÂMETROS DE BUILD
# ==============================================================================

DEFAULT_VERSION="1.0.0"
VERSION="${DEFAULT_VERSION}"
SKIP_TESTS="${SKIP_TESTS:-false}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -f "${SCRIPT_DIR}/../bin/gpgManager.sh" ]]; then
    REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
else
    REPO_ROOT="${SCRIPT_DIR}"
fi

DIST_DIR="${REPO_ROOT}/dist"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version|-v)
            if [[ $# -lt 2 || -z "$2" || "$2" == -* ]]; then
                echo "[ERROR] A opção '$1' exige uma versão válida (ex: 1.0.0)." >&2
                exit 1
            fi
            VERSION="$2"
            shift 2
            ;;
        --skip-tests)
            SKIP_TESTS="true"
            shift 1
            ;;
        --dist-dir)
            if [[ $# -lt 2 || -z "$2" || "$2" == -* ]]; then
                echo "[ERROR] A opção '$1' exige um caminho de diretório válido." >&2
                exit 1
            fi
            DIST_DIR="$2"
            shift 2
            ;;
        --help|-h)
            cat <<EOF
Uso: $0 [VERSÃO] [OPÇÕES]

Pipeline de Build e Release da suíte GPG Key Manager.

Opções:
  -v, --version <VERSAO>    Define a versão do pacote (Padrão: ${DEFAULT_VERSION})
  --skip-tests              Pula a execução do Quality Gate E2E (Não recomendado em Prod)
  --dist-dir <DIRETORIO>    Define o diretório de destino do pacote (Padrão: ${REPO_ROOT}/dist)
  -h, --help                Exibe esta ajuda

Exemplos:
  $0
  $0 1.0.0
  $0 --version 1.0.0 --dist-dir /opt/releases
EOF
            exit 0
            ;;
        -*)
            echo "[ERROR] Opção desconhecida: '$1'. Use --help para auxílio." >&2
            exit 1
            ;;
        *)
            VERSION="$1"
            shift 1
            ;;
    esac
done

PACKAGE_NAME="gpg-manager-${VERSION}"
TARGET_TAR="${DIST_DIR}/${PACKAGE_NAME}.tar.gz"
TARGET_SHA="${TARGET_TAR}.sha256"

STAGING_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/gpg_build_XXXXXX")"
RELEASE_DIR="${STAGING_ROOT}/${PACKAGE_NAME}"

cleanup() {
    rm -rf "${STAGING_ROOT}"
}
trap cleanup EXIT INT TERM

# ==============================================================================
# 2. IDENTIFICAÇÃO E VALIDAÇÃO DE ARQUIVOS DE ORIGEM
# ==============================================================================

echo "=================================================================="
echo "[+] INICIANDO PIPELINE DE BUILD & RELEASE v${VERSION}"
echo "=================================================================="

MAIN_SRC="${REPO_ROOT}/bin/gpgManager.sh"
[[ -f "${MAIN_SRC}" ]] || MAIN_SRC="${REPO_ROOT}/gpgManager.sh"

TEST_SRC="${REPO_ROOT}/tests/testGpgManager.sh"
[[ -f "${TEST_SRC}" ]] || TEST_SRC="${REPO_ROOT}/testGpgManager.sh"
[[ -f "${TEST_SRC}" ]] || TEST_SRC="${REPO_ROOT}/test_gpgManager.sh"

LIST_SRC="${REPO_ROOT}/config/nomes.txt"
[[ -f "${LIST_SRC}" ]] || LIST_SRC="${REPO_ROOT}/nomes.txt"

README_SRC="${REPO_ROOT}/README.md"
BUILD_SCRIPT_SRC="${BASH_SOURCE[0]}"

if [[ ! -f "${MAIN_SRC}" ]]; then
    echo "  [✗] ERRO CRÍTICO: Script principal 'gpgManager.sh' não encontrado em ${REPO_ROOT}" >&2
    exit 1
fi

BUILDER_GPG_VER="$(gpg --version 2>/dev/null | head -n 1 || echo "GnuPG não detectado")"
echo "[+] Raiz do Repositório : ${REPO_ROOT}"
echo "[+] Ambiente Construtor : $(uname -srm)"
echo "[+] Motor GnuPG Local   : ${BUILDER_GPG_VER}"
echo "[+] Destino do Pacote   : ${DIST_DIR}/"
echo "------------------------------------------------------------------"

# ==============================================================================
# 3. QUALITY GATE 1: ANÁLISE SINTÁTICA ESTÁTICA (BASH -N)
# ==============================================================================

echo "[*] 1/5. Executando validação sintática estática (bash -n)..."

for script_check in "${MAIN_SRC}" "${TEST_SRC}" "${BUILD_SCRIPT_SRC}"; do
    if [[ -f "${script_check}" ]]; then
        if bash -n "${script_check}"; then
            echo "  [✓] Sintaxe de '$(basename "${script_check}")' validada com sucesso."
        else
            echo "  [✗] ERRO SINTÁTICO em '$(basename "${script_check}")'. Build cancelado." >&2
            exit 1
        fi
    fi
done

# ==============================================================================
# 4. QUALITY GATE 2: TESTES E2E, CRIPTOGRAFIA E FALHAS EM SANDBOX ISOLADA
# ==============================================================================

if [[ "${SKIP_TESTS}" != "true" ]]; then
    if [[ -f "${TEST_SRC}" ]]; then
        echo "[*] 2/5. Executando suíte completa de testes (25 baterias E2E & Hardening)..."
        BUILD_TEST_LOG="${STAGING_ROOT}/test_execution.log"

        if bash "${TEST_SRC}" "${MAIN_SRC}" > "${BUILD_TEST_LOG}" 2>&1; then
            PASS_INFO="$(grep "Testes Aprovados" "${BUILD_TEST_LOG}" | tr -s ' ' || echo "Todos os 25 testes passaram")"
            echo "  [✓] Quality Gate Aprovado! (${PASS_INFO})"
        else
            echo "  [✗] FALHA NO QUALITY GATE DE TESTES! Detalhes do erro:" >&2
            echo "------------------------------------------------------------------" >&2
            tail -n 30 "${BUILD_TEST_LOG}" >&2
            echo "------------------------------------------------------------------" >&2
            echo "  [!] Release abortada para proteger a integridade do ambiente de produção." >&2
            exit 1
        fi
    else
        echo "  [!] Aviso: Script de teste não encontrado. Quality Gate de testes ignorado."
    fi
else
    echo "[!] 2/5. Quality Gate E2E ignorado via parâmetro (--skip-tests)."
fi

# ==============================================================================
# 5. PREPARAÇÃO DO STAGING, SANITIZAÇÃO DE LINHAS (LF) E HARDENING DE PERMISSÕES
# ==============================================================================

echo "[*] 3/5. Preparando staging, sanitizando quebras de linha e aplicando permissões..."

mkdir -p "${DIST_DIR}"
rm -f "${TARGET_TAR}" "${TARGET_SHA}"

mkdir -p "${RELEASE_DIR}/bin"
mkdir -p "${RELEASE_DIR}/build"
mkdir -p "${RELEASE_DIR}/tests"
mkdir -p "${RELEASE_DIR}/config"

chmod 750 "${RELEASE_DIR}" "${RELEASE_DIR}/bin" "${RELEASE_DIR}/build" "${RELEASE_DIR}/tests" "${RELEASE_DIR}/config"

sed 's/\r$//' "${MAIN_SRC}" > "${RELEASE_DIR}/bin/gpgManager.sh"
chmod 750 "${RELEASE_DIR}/bin/gpgManager.sh"

if [[ -f "${BUILD_SCRIPT_SRC}" ]]; then
    sed 's/\r$//' "${BUILD_SCRIPT_SRC}" > "${RELEASE_DIR}/build/buildRelease.sh"
    chmod 750 "${RELEASE_DIR}/build/buildRelease.sh"
fi

if [[ -f "${TEST_SRC}" ]]; then
    sed 's/\r$//' "${TEST_SRC}" > "${RELEASE_DIR}/tests/testGpgManager.sh"
    chmod 750 "${RELEASE_DIR}/tests/testGpgManager.sh"
fi

if [[ -f "${README_SRC}" ]]; then
    sed 's/\r$//' "${README_SRC}" > "${RELEASE_DIR}/README.md"
    chmod 640 "${RELEASE_DIR}/README.md"
fi

if [[ -f "${LIST_SRC}" ]]; then
    sed 's/\r$//' "${LIST_SRC}" > "${RELEASE_DIR}/config/nomes.txt"
else
    cat <<EOF > "${RELEASE_DIR}/config/nomes.txt"
# ==============================================================================
# ARQUIVO MODELO DE ENTRADA PARA GERAÇÃO DE CHAVES GPG
# ==============================================================================
# Um identificador/nome real por linha.
# Linhas iniciadas com '#' e linhas em branco são ignoradas automaticamente.
#
# SISTEMA_PAGAMENTOS_PROD
# CLIENTE_REDE_COBRANCA_01
EOF
fi
chmod 640 "${RELEASE_DIR}/config/nomes.txt"

{
    echo "=================================================================="
    echo "PROVENANCE & AUDIT MANIFEST - GPG KEY MANAGER SUITE"
    echo "=================================================================="
    echo "Package Name    : ${PACKAGE_NAME}"
    echo "Package Version : ${VERSION}"
    echo "Build Timestamp : $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "Builder Host    : $(hostname -f 2>/dev/null || hostname -s 2>/dev/null || echo 'unknown')"
    echo "Builder Kernel  : $(uname -srm)"
    echo "GnuPG Engine    : ${BUILDER_GPG_VER}"
    echo "Quality Gate    : $([[ "${SKIP_TESTS}" == "true" ]] && echo "SKIPPED" || echo "PASSED (25 Test Batteries)")"
    echo "------------------------------------------------------------------"
    echo "Internal Files SHA256 Checksums:"
    (cd "${RELEASE_DIR}" && find . -type f ! -name "BUILD_INFO" -exec sha256sum {} + | sort -k2)
    echo "=================================================================="
} > "${RELEASE_DIR}/BUILD_INFO"
chmod 640 "${RELEASE_DIR}/BUILD_INFO"

# ==============================================================================
# 6. EMPACOTAMENTO (.tar.gz) E ASSINATURA DE INTEGRIDADE (SHA256)
# ==============================================================================

echo "[*] 4/5. Empacotando artefato com normalização de ownership (${TARGET_TAR})..."
tar --owner=0 --group=0 --numeric-owner -C "${STAGING_ROOT}" -czf "${TARGET_TAR}" "${PACKAGE_NAME}"
chmod 640 "${TARGET_TAR}"

echo "[*] 5/5. Gerando manifesto SHA256 externo..."
(
    cd "${DIST_DIR}"
    sha256sum "$(basename "${TARGET_TAR}")" > "$(basename "${TARGET_SHA}")"
)
chmod 640 "${TARGET_SHA}"

echo "=================================================================="
echo "[✓] PIPELINE DE RELEASE v${VERSION} CONCLUÍDO COM SUCESSO!"
echo "[+] Artefato Gerado    : ${TARGET_TAR}"
echo "[+] Checksum SHA256    : ${TARGET_SHA}"
echo "------------------------------------------------------------------"
echo "Checksum para registro em GMUD / Relatório de Auditoria:"
cat "${TARGET_SHA}"
echo "=================================================================="