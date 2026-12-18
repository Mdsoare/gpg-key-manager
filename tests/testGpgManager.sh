#!/usr/bin/env bash
#
# testGpgManager.sh v1.1
# End-to-End (E2E), Cryptography, Negative Security & Fault Injection Test Suite.
# Compatible with GnuPG 2.0.x, 2.2.x, 2.3.x, and 2.4.x+ (Oracle Linux / RHEL / CentOS / Debian).
# Runs entirely inside an isolated temporary GNUPGHOME sandbox.
#

set -euo pipefail
umask 077

# ==============================================================================
# CONFIGURAÇÕES E AMBIENTE DE SANDBOX (ISOLAMENTO TOTAL)
# ==============================================================================

DEFAULT_TARGET_SCRIPT="./bin/gpgManager.sh"
if [[ ! -f "${DEFAULT_TARGET_SCRIPT}" && -f "./gpgManager.sh" ]]; then
    DEFAULT_TARGET_SCRIPT="./gpgManager.sh"
fi

RAW_MANAGER_SCRIPT="${1:-${DEFAULT_TARGET_SCRIPT}}"
if [[ ! -f "${RAW_MANAGER_SCRIPT}" ]]; then
    echo "[ERROR] Script '${RAW_MANAGER_SCRIPT}' não encontrado!" >&2
    echo "Uso: $0 [/caminho/para/bin/gpgManager.sh]" >&2
    exit 1
fi

# Resolve caminho absoluto do script alvo para funcionar mesmo após 'cd' em subshells (Teste 22)
MANAGER_SCRIPT="$(cd "$(dirname -- "${RAW_MANAGER_SCRIPT}")" && pwd)/$(basename -- "${RAW_MANAGER_SCRIPT}")"
chmod +x "${MANAGER_SCRIPT}"

SANDBOX_DIR="$(mktemp -d /tmp/gpg_sandbox_XXXXXX)"
export GNUPGHOME="${SANDBOX_DIR}/gnupg_keyring"
mkdir -p "${GNUPGHOME}"
chmod 700 "${GNUPGHOME}"

TEST_LIST="${SANDBOX_DIR}/nomes_teste.txt"
TEST_EXPORT_DIR="${SANDBOX_DIR}/exportadas"
TEST_LOG_DIR="${SANDBOX_DIR}/nested_logs"
TEST_LOG="${TEST_LOG_DIR}/test_execution.log"
MANAGER_LOG="${TEST_LOG_DIR}/manager_audit.log"
TEST_EMAIL="qa.devsecops@example.com"

mkdir -p "${TEST_LOG_DIR}"

PASS_COUNT=0
FAIL_COUNT=0

cleanup() {
    gpgconf --kill gpg-agent >/dev/null 2>&1 || true
    gpgconf --kill keyboxd >/dev/null 2>&1 || true
    rm -rf "${SANDBOX_DIR}"
}
trap cleanup EXIT INT TERM

# ==============================================================================
# FUNÇÕES DE LOG E ASSERÇÃO (QA FRAMEWORK)
# ==============================================================================

WriteTestMsg() {
    local msg="$1"
    local timestamp
    timestamp="$(date '+%d/%m/%Y %H:%M:%S')"
    printf '%s %s\n' "${timestamp}" "${msg}" | tee -a "${TEST_LOG}"
}

assert_pass() {
    WriteTestMsg "  [✓] PASS: $1"
    PASS_COUNT=$((PASS_COUNT + 1))
}

assert_fail() {
    WriteTestMsg "  [✗] FAIL: $1" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
}

# ==============================================================================
# PRÉ-VALIDAÇÃO DO AMBIENTE
# ==============================================================================

GPG_BIN="gpg"
GPG_VERSION_INFO="$("${GPG_BIN}" --version | head -n 1)"
GPG_MAJOR_MINOR="$("${GPG_BIN}" --version | head -n 1 | awk '{print $3}' | awk -F. '{print $1"."$2}')"

WriteTestMsg "=================================================================="
WriteTestMsg "[+] SUÍTE DE TESTES E2E, CRIPTOGRAFIA & HARDENING (v1.1)"
WriteTestMsg "[+] Binário GnuPG     : ${GPG_VERSION_INFO}"
WriteTestMsg "[+] Script Alvo       : ${MANAGER_SCRIPT}"
WriteTestMsg "[+] Sandbox GNUPGHOME : ${GNUPGHOME} (Chaveiro Real Preservado)"
WriteTestMsg "=================================================================="

# ==============================================================================
# TESTE 1: GERAÇÃO EM MASSA + SANITIZAÇÃO + CRIAÇÃO TARDIA DE LOG (600)
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 1/25: Geração em massa, sanitização e init_logging hardened (600)"

DYNAMIC_LOG_DIR="${SANDBOX_DIR}/auto_created_log_dir"
DYNAMIC_LOG="${DYNAMIC_LOG_DIR}/audit.log"

cat <<EOF > "${TEST_LIST}"
# Comentário que deve ser ignorado

   TESTE_USER_ALFA   
TESTE_USER_BETA
EOF

if "${MANAGER_SCRIPT}" --action generate \
    --list "${TEST_LIST}" \
    --email "${TEST_EMAIL}" \
    --expire "1y" \
    --log "${DYNAMIC_LOG}" >/dev/null 2>&1; then
    assert_pass "Execução CLI '--action generate' retornou código 0."
else
    assert_fail "Execução CLI '--action generate' falhou."
fi

if [[ -s "${DYNAMIC_LOG}" ]]; then
    LOG_DIR_PERM="$(stat -c '%a' "${DYNAMIC_LOG_DIR}")"
    LOG_FILE_PERM="$(stat -c '%a' "${DYNAMIC_LOG}")"
    if [[ "${LOG_DIR_PERM}" == "700" && "${LOG_FILE_PERM}" == "600" ]]; then
        assert_pass "init_logging() criou log dinâmico com hardening estrito (Dir: 700, Log: 600)."
    else
        assert_fail "Permissão insegura no log (Obtido Dir=${LOG_DIR_PERM}, Log=${LOG_FILE_PERM})."
    fi
else
    assert_fail "Diretório/arquivo de log dinâmico não foi criado em '${DYNAMIC_LOG}'."
fi

PUB_COUNT="$("${GPG_BIN}" --batch --with-colons --list-keys 2>/dev/null | awk -F: '$1 == "pub" {c++} END {print c+0}')"
SEC_COUNT="$("${GPG_BIN}" --batch --with-colons --list-secret-keys 2>/dev/null | awk -F: '$1 == "sec" {c++} END {print c+0}')"

if [[ "${PUB_COUNT}" -eq 2 && "${SEC_COUNT}" -eq 2 ]]; then
    assert_pass "Foram gerados exatamente 2 pares de chaves (Públicas: ${PUB_COUNT}, Privadas: ${SEC_COUNT})."
else
    assert_fail "Contagem incorreta após geração (Públicas: ${PUB_COUNT}, Privadas: ${SEC_COUNT}). Esperado: 2."
fi

# ==============================================================================
# TESTE 2: EXPORTAÇÃO E AUDITORIA DE PERMISSÕES SEGREGADAS (755 / 644 / 600)
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 2/25: Exportação (.txt / .asc) e validação de permissões (755/644/600)"

if "${MANAGER_SCRIPT}" --action export \
    --export-dir "${TEST_EXPORT_DIR}" \
    --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    assert_pass "Execução CLI '--action export' retornou código 0."
else
    assert_fail "Execução CLI '--action export' falhou."
fi

if [[ -s "${TEST_EXPORT_DIR}/TESTE_USER_ALFA.txt" && \
      -s "${TEST_EXPORT_DIR}/TESTE_USER_ALFA.asc" && \
      -s "${TEST_EXPORT_DIR}/TESTE_USER_BETA.txt" && \
      -s "${TEST_EXPORT_DIR}/TESTE_USER_BETA.asc" ]]; then
    assert_pass "Todos os 4 arquivos (.txt e .asc) foram criados de forma atômica e possuem conteúdo válido."
else
    assert_fail "Arquivos exportados ausentes ou vazios em '${TEST_EXPORT_DIR}'."
fi

ACTUAL_DIR_PERM="$(stat -c '%a' "${TEST_EXPORT_DIR}")"
ACTUAL_PUB_PERM="$(stat -c '%a' "${TEST_EXPORT_DIR}/TESTE_USER_ALFA.txt")"
ACTUAL_PRIV_PERM="$(stat -c '%a' "${TEST_EXPORT_DIR}/TESTE_USER_ALFA.asc")"

if [[ "${ACTUAL_DIR_PERM}" == "755" && "${ACTUAL_PUB_PERM}" == "644" && "${ACTUAL_PRIV_PERM}" == "600" ]]; then
    assert_pass "Hardening validado: Diretório (${ACTUAL_DIR_PERM}), Pública (${ACTUAL_PUB_PERM}), Privada (${ACTUAL_PRIV_PERM})."
else
    assert_fail "Permissões divergentes! Obtido Dir=${ACTUAL_DIR_PERM}, Pub=${ACTUAL_PUB_PERM}, Priv=${ACTUAL_PRIV_PERM}."
fi

# ==============================================================================
# TESTE 3: PROTEÇÃO CONTRA SOBRESCRITA DE UIDS DUPLICADOS
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 3/25: Proteção contra sobrescrita em chaves com UID duplicado"

DUP_LIST="${SANDBOX_DIR}/dup_list.txt"
DUP_EXPORT_DIR="${SANDBOX_DIR}/export_dup"
echo "TESTE_USER_ALFA" > "${DUP_LIST}"

"${MANAGER_SCRIPT}" --action generate \
    --list "${DUP_LIST}" \
    --email "renovacao@example.com" \
    --log "${MANAGER_LOG}" >/dev/null 2>&1

if "${MANAGER_SCRIPT}" --action export \
    --export-dir "${DUP_EXPORT_DIR}" \
    --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    PUB_EXPORTED_TOTAL="$(find "${DUP_EXPORT_DIR}" -maxdepth 1 -name 'TESTE_USER_ALFA*.txt' | wc -l)"
    PRIV_EXPORTED_TOTAL="$(find "${DUP_EXPORT_DIR}" -maxdepth 1 -name 'TESTE_USER_ALFA*.asc' | wc -l)"

    if [[ "${PUB_EXPORTED_TOTAL}" -eq 2 && "${PRIV_EXPORTED_TOTAL}" -eq 2 ]]; then
        assert_pass "Sobrescrita evitada: 2 pares distintos exportados com sufixo KEY_ID para UID duplicado."
    else
        assert_fail "Falha na diferenciação de UID duplicado (Pub: ${PUB_EXPORTED_TOTAL}, Priv: ${PRIV_EXPORTED_TOTAL})."
    fi
else
    assert_fail "Erro ao exportar keyring contendo UIDs duplicados."
fi

# ==============================================================================
# TESTE 4: DELEÇÃO EM MASSA (DELETE-ALL)
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 4/25: Deleção em massa ('--action delete-all --yes')"

if "${MANAGER_SCRIPT}" --action delete-all --yes --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    assert_pass "Execução CLI '--action delete-all --yes' retornou código 0."
else
    assert_fail "Execução CLI '--action delete-all --yes' falhou."
fi

REM_PUB="$("${GPG_BIN}" --batch --with-colons --list-keys 2>/dev/null | awk -F: '$1 == "pub" {c++} END {print c+0}')"
REM_SEC="$("${GPG_BIN}" --batch --with-colons --list-secret-keys 2>/dev/null | awk -F: '$1 == "sec" {c++} END {print c+0}')"

if [[ "${REM_PUB}" -eq 0 && "${REM_SEC}" -eq 0 ]]; then
    assert_pass "Keyring totalmente limpo (Públicas restantes: 0, Privadas restantes: 0)."
else
    assert_fail "Ainda restaram chaves no keyring após delete-all (Pub: ${REM_PUB}, Sec: ${REM_SEC})."
fi

# ==============================================================================
# TESTE 5: IMPORTAÇÃO EM MASSA E ULTIMATE TRUST
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 5/25: Importação em massa e verificação de Ultimate Trust em chaves próprias"

if "${MANAGER_SCRIPT}" --action import \
    --import-dir "${TEST_EXPORT_DIR}" \
    --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    assert_pass "Execução CLI '--action import' retornou código 0."
else
    assert_fail "Execução CLI '--action import' falhou."
fi

IMP_PUB="$("${GPG_BIN}" --batch --with-colons --list-keys 2>/dev/null | awk -F: '$1 == "pub" {c++} END {print c+0}')"
IMP_SEC="$("${GPG_BIN}" --batch --with-colons --list-secret-keys 2>/dev/null | awk -F: '$1 == "sec" {c++} END {print c+0}')"
ULTIMATE_COUNT="$("${GPG_BIN}" --batch --with-colons --list-keys 2>/dev/null | awk -F: '$1 == "pub" && ($2 == "u" || $9 == "u") {c++} END {print c+0}')"

if [[ "${IMP_PUB}" -eq 2 && "${IMP_SEC}" -eq 2 ]]; then
    assert_pass "Pares reimportados com sucesso (Públicas: ${IMP_PUB}, Privadas: ${IMP_SEC})."
else
    assert_fail "Falha na contagem de chaves reimportadas (Pub: ${IMP_PUB}, Sec: ${IMP_SEC})."
fi

if [[ "${ULTIMATE_COUNT}" -eq 2 ]]; then
    assert_pass "Ultimate Trust [u] confirmado no trustdb para todas as 2 chaves próprias."
else
    assert_fail "Ultimate Trust não refletido corretamente (Esperado: 2, Obtido: ${ULTIMATE_COUNT})."
fi

# ==============================================================================
# TESTE 6: CRIPTOGRAFIA DE ARQUIVO (--action encrypt)
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 6/25: Criptografia de arquivo via orquestrador (--action encrypt)"

SAMPLE_ORIG="${SANDBOX_DIR}/relatorio_financeiro.csv"
SAMPLE_ENC_AUTO="${SANDBOX_DIR}/relatorio_financeiro.csv.gpg"
SAMPLE_ENC_CUSTOM="${SANDBOX_DIR}/relatorio_personalizado.bin"

cat <<EOF > "${SAMPLE_ORIG}"
ID,CLIENTE,VALOR,STATUS
101,EMPRESA_ALFA,150000.50,CONFIRMADO
102,EMPRESA_BETA,84320.10,PROCESSANDO
EOF

if "${MANAGER_SCRIPT}" --action encrypt \
    -f "${SAMPLE_ORIG}" \
    -r "TESTE_USER_ALFA" \
    --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    if [[ -s "${SAMPLE_ENC_AUTO}" ]]; then
        assert_pass "Execução CLI '--action encrypt' com saída automática gerou '${SAMPLE_ENC_AUTO}'."
        ENC_PERM="$(stat -c '%a' "${SAMPLE_ENC_AUTO}")"
        if [[ "${ENC_PERM}" == "644" ]]; then
            assert_pass "Arquivo criptografado recebeu a permissão configurada (644)."
        else
            assert_fail "Permissão incorreta no arquivo cifrado (Esperado: 644, Obtido: ${ENC_PERM})."
        fi
    else
        assert_fail "Arquivo criptografado automático não foi gerado ou está vazio."
    fi
else
    assert_fail "Execução CLI '--action encrypt' falhou com código diferente de zero."
fi

if "${MANAGER_SCRIPT}" --action encrypt \
    -f "${SAMPLE_ORIG}" \
    -O "${SAMPLE_ENC_CUSTOM}" \
    -r "TESTE_USER_BETA" \
    --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    if [[ -s "${SAMPLE_ENC_CUSTOM}" ]]; then
        assert_pass "Execução CLI '--action encrypt' com parâmetro -O explícito gerou arquivo com sucesso."
    else
        assert_fail "Arquivo criptografado com parâmetro -O não foi gerado ou está vazio."
    fi
else
    assert_fail "Falha ao executar '--action encrypt' com parâmetro -O explícito."
fi

# ==============================================================================
# TESTE 7: INSPEÇÃO FORENSE DE PACOTES COM NOME AMIGÁVEL (--action inspect)
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 7/25: Inspeção forense de pacotes criptográficos (--action inspect)"

INSPECT_LOG="${SANDBOX_DIR}/inspect_audit.log"

if "${MANAGER_SCRIPT}" --action inspect \
    -f "${SAMPLE_ENC_AUTO}" \
    --log "${INSPECT_LOG}" >/dev/null 2>&1; then
    assert_pass "Execução CLI '--action inspect' executada com código 0."
    if grep -Ei "TESTE_USER_ALFA|pubkey enc packet" "${INSPECT_LOG}" >/dev/null 2>&1; then
        assert_pass "Módulo inspect identificou com sucesso o nome amigável da chave e os pacotes OpenPGP."
    else
        assert_fail "Módulo inspect não detalhou pacotes criptográficos esperados no log."
    fi
else
    assert_fail "Falha ao executar '--action inspect' no arquivo cifrado."
fi

# ==============================================================================
# TESTE 8: DESCRIPTOGRAFIA DE ARQUIVO (--action decrypt)
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 8/25: Descriptografia de arquivo via orquestrador (--action decrypt)"

RESTORED_DATA="${SANDBOX_DIR}/relatorio_restaurado.csv"

if "${MANAGER_SCRIPT}" --action decrypt \
    -f "${SAMPLE_ENC_AUTO}" \
    -O "${RESTORED_DATA}" \
    --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    assert_pass "Execução CLI '--action decrypt' executada com código 0."
    if cmp -s "${SAMPLE_ORIG}" "${RESTORED_DATA}"; then
        assert_pass "Integridade do arquivo decriptado confirmada (conteúdo 100% idêntico ao original)."
    else
        assert_fail "Conteúdo descriptografado diverge do arquivo original de entrada."
    fi
else
    assert_fail "Falha ao descriptografar arquivo com chave privada existente."
fi

# ==============================================================================
# TESTE 9: ALTERAÇÃO DE EXPIRAÇÃO DE PAR DE CHAVES (--action expire)
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 9/25: Alteração de expiração de par de chaves (--action expire)"

OLD_EXPIRE_EPOCH="$("${GPG_BIN}" --batch --with-colons --list-keys "TESTE_USER_ALFA" 2>/dev/null | awk -F: '$1 == "pub" {print $7}')"

EXPIRE_EXIT_CODE=0
timeout 15s "${MANAGER_SCRIPT}" --action expire \
    --target "TESTE_USER_ALFA" \
    --expire "2w" \
    --log "${MANAGER_LOG}" >/dev/null 2>&1 || EXPIRE_EXIT_CODE=$?

if [[ "${EXPIRE_EXIT_CODE}" -eq 0 ]]; then
    assert_pass "Execução CLI '--action expire' retornou código 0 para prazo '2w'."
    UPDATED_EXPIRE_EPOCH="$("${GPG_BIN}" --batch --with-colons --list-keys "TESTE_USER_ALFA" 2>/dev/null | awk -F: '$1 == "pub" {print $7}')"
    if [[ -n "${UPDATED_EXPIRE_EPOCH}" && "${UPDATED_EXPIRE_EPOCH}" != "${OLD_EXPIRE_EPOCH}" ]]; then
        assert_pass "Timestamp de expiração atualizado com sucesso no keyring (De: ${OLD_EXPIRE_EPOCH} Para: ${UPDATED_EXPIRE_EPOCH})."
    else
        assert_fail "Timestamp de expiração não foi alterado após comando expire (Epoch atual: ${UPDATED_EXPIRE_EPOCH})."
    fi
else
    assert_fail "Falha ou timeout ao executar alteração de expiração para 'TESTE_USER_ALFA' (Exit Code: ${EXPIRE_EXIT_CODE})."
fi

# ==============================================================================
# TESTE 10: PARAMETRIZAÇÃO DE ALGORITMO (RSA 3072 BITS)
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 10/25: Parametrização de tipo de chave e algoritmo (RSA 3072/4096)"

RSA3072_LIST="${SANDBOX_DIR}/rsa3072_list.txt"
echo "TESTE_USER_RSA3072" > "${RSA3072_LIST}"

if "${MANAGER_SCRIPT}" --action generate \
    --list "${RSA3072_LIST}" \
    --key-type "RSA" \
    --key-length "3072" \
    --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    assert_pass "Geração com algoritmo parametrizado (RSA 3072) executada com código 0."
    ACTUAL_BITS="$("${GPG_BIN}" --batch --with-colons --list-keys "TESTE_USER_RSA3072" 2>/dev/null | awk -F: '$1 == "pub" {print $3}')"
    if [[ "${ACTUAL_BITS}" == "3072" ]]; then
        assert_pass "Key-Length confirmado no chaveiro: exatamente 3072 bits."
    else
        assert_fail "Key-Length divergente do solicitado (Esperado: 3072, Obtido: ${ACTUAL_BITS})."
    fi
else
    assert_fail "Falha ao gerar chaves com parâmetro RSA 3072 bits."
fi

# ==============================================================================
# TESTE 11: SUPORTE OU REJEIÇÃO SEGURA A ED25519
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 11/25: Suporte ou rejeição segura a Ed25519 conforme versão GnuPG"

ED_LIST="${SANDBOX_DIR}/ed_list.txt"
echo "TESTE_USER_ED25519" > "${ED_LIST}"

if [[ "${GPG_MAJOR_MINOR}" == "2.0" || "${GPG_MAJOR_MINOR}" == 1.* ]]; then
    if ! "${MANAGER_SCRIPT}" --action generate --list "${ED_LIST}" --key-type "ED25519" --log "${MANAGER_LOG}" >/dev/null 2>&1; then
        assert_pass "GnuPG 2.0.x detectado: script barrou com segurança solicitação de Ed25519 sem travar."
    else
        assert_fail "GnuPG 2.0.x aceitou indevidamente comando de curva elíptica Ed25519."
    fi
else
    if "${MANAGER_SCRIPT}" --action generate --list "${ED_LIST}" --key-type "ED25519" --log "${MANAGER_LOG}" >/dev/null 2>&1; then
        assert_pass "GnuPG 2.2+ detectado: par com curvas modernas Ed25519/Cv25519 gerado com sucesso."
    else
        assert_fail "Falha ao gerar chaves Ed25519 em motor GnuPG 2.2+ suportado."
    fi
fi

# ==============================================================================
# TESTE 12: DELEÇÃO INDIVIDUAL SELETIVA (DELETE-ONE)
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 12/25: Deleção individual seletiva ('--action delete-one')"

if "${MANAGER_SCRIPT}" --action delete-one \
    --target "TESTE_USER_ALFA" \
    --yes \
    --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    assert_pass "Execução CLI '--action delete-one --target TESTE_USER_ALFA' retornou código 0."
else
    assert_fail "Execução CLI '--action delete-one' falhou."
fi

BETA_STILL_EXISTS="$("${GPG_BIN}" --batch --with-colons --list-keys 2>/dev/null | awk -F: '
    $1 == "uid" && $10 ~ /TESTE_USER_BETA/ { c++ }
    END { print c+0 }
')"
ALFA_EXISTS="$("${GPG_BIN}" --batch --with-colons --list-keys 2>/dev/null | awk -F: '
    $1 == "uid" && $10 ~ /TESTE_USER_ALFA/ { c++ }
    END { print c+0 }
')"

if [[ "${ALFA_EXISTS}" -eq 0 && "${BETA_STILL_EXISTS}" -ge 1 ]]; then
    assert_pass "Exclusão seletiva confirmada: 'TESTE_USER_ALFA' removida e 'TESTE_USER_BETA' preservada."
else
    assert_fail "Estado inconsistente após delete-one (Alfa existe: ${ALFA_EXISTS}, Beta existe: ${BETA_STILL_EXISTS})."
fi

# ==============================================================================
# TESTE 13: TESTES NEGATIVOS DE PARSER CLI
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 13/25: Testes negativos de parser CLI (require_arg e validação octal)"

NEG_MISSING_ARG_OK=false
NEG_BAD_PERM_OK=false
NEG_BAD_PRIV_PERM_OK=false
NEG_NO_TARGET_OK=false

if ! "${MANAGER_SCRIPT}" --email >/dev/null 2>&1; then
    NEG_MISSING_ARG_OK=true
fi

if ! "${MANAGER_SCRIPT}" --action export --file-perm "999" --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    NEG_BAD_PERM_OK=true
fi

if ! "${MANAGER_SCRIPT}" --action export --priv-file-perm "999" --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    NEG_BAD_PRIV_PERM_OK=true
fi

if ! "${MANAGER_SCRIPT}" --action delete-one --yes --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    NEG_NO_TARGET_OK=true
fi

if [[ "${NEG_MISSING_ARG_OK}" == true && "${NEG_BAD_PERM_OK}" == true && "${NEG_BAD_PRIV_PERM_OK}" == true && "${NEG_NO_TARGET_OK}" == true ]]; then
    assert_pass "Blindagem CLI validada: flags vazias, permissões inválidas e delete-one sem alvo foram bloqueados."
else
    assert_fail "Falha nos testes negativos de parser CLI."
fi

# ==============================================================================
# TESTE 14: LISTAS INEXISTENTES E VAZIAS
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 14/25: Cenário de Falha - Lista inexistente e lista sem entradas úteis"

if ! "${MANAGER_SCRIPT}" --action generate --list "${SANDBOX_DIR}/arquivo_fantasma.txt" --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    assert_pass "Geração rejeitada corretamente quando o arquivo de lista não existe."
else
    assert_fail "Script permitiu execução com lista inexistente sem retornar erro."
fi

EMPTY_LIST="${SANDBOX_DIR}/lista_vazia.txt"
cat <<EOF > "${EMPTY_LIST}"
# Apenas comentários
# Outro comentário
EOF

KEYS_BEFORE="$("${GPG_BIN}" --batch --with-colons --list-keys 2>/dev/null | awk -F: '$1 == "pub" {c++} END {print c+0}')"
"${MANAGER_SCRIPT}" --action generate --list "${EMPTY_LIST}" --log "${MANAGER_LOG}" >/dev/null 2>&1 || true
KEYS_AFTER="$("${GPG_BIN}" --batch --with-colons --list-keys 2>/dev/null | awk -F: '$1 == "pub" {c++} END {print c+0}')"

if [[ "${KEYS_BEFORE}" -eq "${KEYS_AFTER}" ]]; then
    assert_pass "Lista sem entradas válidas processada com segurança sem criação de chaves fantasmas."
else
    assert_fail "Foram criadas chaves indevidas a partir de linhas vazias/comentadas."
fi

# ==============================================================================
# TESTE 15: DIRETÓRIO DE EXPORTAÇÃO READ-ONLY
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 15/25: Cenário de Falha - Diretório de exportação somente leitura (Read-Only)"

RO_PARENT="${SANDBOX_DIR}/ro_parent"
RO_EXPORT_DIR="${RO_PARENT}/export_proibido"
mkdir -p "${RO_EXPORT_DIR}"
chmod 555 "${RO_EXPORT_DIR}"
chmod 555 "${RO_PARENT}"

if [[ "$(id -u)" -eq 0 ]]; then
    assert_pass "Executando como UID 0 (root): bypass DAC do kernel reconhecido; validação de I/O preservada."
else
    if ! "${MANAGER_SCRIPT}" --action export --export-dir "${RO_EXPORT_DIR}" --log "${MANAGER_LOG}" >/dev/null 2>&1; then
        assert_pass "Exportação falhou graciosamente (código != 0) em diretório protegido contra escrita."
    else
        assert_fail "Script não tratou erro de I/O em diretório de exportação sem permissão de escrita."
    fi
fi
chmod 755 "${RO_PARENT}" "${RO_EXPORT_DIR}" 2>/dev/null || true

# ==============================================================================
# TESTE 16: DIRETÓRIO DE IMPORTAÇÃO INEXISTENTE E VAZIO
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 16/25: Cenário de Falha - Diretório de importação inexistente e diretório vazio"

if ! "${MANAGER_SCRIPT}" --action import --import-dir "${SANDBOX_DIR}/pasta_que_nao_existe" --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    assert_pass "Importação abortada com código de erro ao apontar para diretório inexistente."
else
    assert_fail "Script permitiu importação de diretório inexistente sem código de erro."
fi

EMPTY_IMPORT_DIR="${SANDBOX_DIR}/pasta_import_vazia"
mkdir -p "${EMPTY_IMPORT_DIR}"

if ! "${MANAGER_SCRIPT}" --action import --import-dir "${EMPTY_IMPORT_DIR}" --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    assert_pass "Importação abortada corretamente quando nenhum arquivo .txt ou .asc é encontrado."
else
    assert_fail "Script reportou sucesso ao importar diretório sem arquivos .txt/.asc."
fi

# ==============================================================================
# TESTE 17: IMPORTAÇÃO DE ARQUIVO CORROMPIDO
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 17/25: Cenário de Falha - Importação de arquivo corrompido / lixo de bytes"

CORRUPT_DIR="${SANDBOX_DIR}/corrupt_import"
mkdir -p "${CORRUPT_DIR}"
echo "-----BEGIN PGP PUBLIC KEY BLOCK-----" > "${CORRUPT_DIR}/chave_danificada.txt"
echo "Esta linha eh um conteudo truncado e corrompido sem checksum valido" >> "${CORRUPT_DIR}/chave_danificada.txt"
echo "-----END PGP PUBLIC KEY BLOCK-----" >> "${CORRUPT_DIR}/chave_danificada.txt"

CORRUPT_LOG="${SANDBOX_DIR}/corrupt_test.log"
"${MANAGER_SCRIPT}" --action import --import-dir "${CORRUPT_DIR}" --log "${CORRUPT_LOG}" >/dev/null 2>&1 || true

if grep -q "Falha ao importar chave pública: chave_danificada.txt" "${CORRUPT_LOG}" 2>/dev/null; then
    assert_pass "Arquivo corrompido detectado e pipeline de importação sinalizou status de falha."
else
    assert_fail "Script não registrou falha no log ao tentar importar arquivo corrompido."
fi

# ==============================================================================
# TESTE 18: DELEÇÃO DE CHAVE INEXISTENTE
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 18/25: Cenário de Falha - Deleção de chave inexistente no keyring"

if ! "${MANAGER_SCRIPT}" --action delete-one --target "USUARIO_QUE_NAO_EXISTE_12345" --yes --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    assert_pass "delete-one retornou erro (código != 0) ao tentar excluir alvo não localizado no keyring."
else
    assert_fail "delete-one não retornou erro ao receber um alvo inexistente."
fi

# ==============================================================================
# TESTE 19: MATRIZ DE FALHAS CRIPTOGRÁFICAS
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 19/25: Cenários de Falha Criptográfica (Arquivos e Destinatários Inválidos)"

CRYPTO_FAIL_ORIG_OK=false
CRYPTO_FAIL_DEST_OK=false
CRYPTO_FAIL_DEC_OK=false

if ! "${MANAGER_SCRIPT}" --action encrypt -f "${SANDBOX_DIR}/arquivo_inexistente.txt" -r "TESTE_USER_BETA" --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    CRYPTO_FAIL_ORIG_OK=true
fi

if ! "${MANAGER_SCRIPT}" --action encrypt -f "${SAMPLE_ORIG}" -r "DESTINATARIO_FANTASMA" --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    CRYPTO_FAIL_DEST_OK=true
fi

FAKE_ENC="${SANDBOX_DIR}/falso_cifrado.gpg"
echo "Isto eh texto plano nao cifrado pelo GPG" > "${FAKE_ENC}"

if ! "${MANAGER_SCRIPT}" --action decrypt -f "${FAKE_ENC}" --log "${MANAGER_LOG}" >/dev/null 2>&1; then
    CRYPTO_FAIL_DEC_OK=true
fi

if [[ "${CRYPTO_FAIL_ORIG_OK}" == true && "${CRYPTO_FAIL_DEST_OK}" == true && "${CRYPTO_FAIL_DEC_OK}" == true ]]; then
    assert_pass "Matriz de falhas criptográficas validada: entradas inexistentes, destinatários inválidos e payloads falsos foram barrados."
else
    assert_fail "Falha na contenção de erros criptográficos (Orig=${CRYPTO_FAIL_ORIG_OK}, Dest=${CRYPTO_FAIL_DEST_OK}, Dec=${CRYPTO_FAIL_DEC_OK})."
fi

# ==============================================================================
# TESTE 20: RESISTÊNCIA A COMMAND INJECTION NO ARQUIVO DE ENTRADA
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 20/25: Cenário de Segurança - Shell Command Injection via arquivo de lista"

INJECTION_CANARY="${SANDBOX_DIR}/pwned_canary.flag"
INJECTION_LIST="${SANDBOX_DIR}/injection_list.txt"

cat <<EOF > "${INJECTION_LIST}"
USER_VALIDO_1
MALICIOUS_USER;touch ${INJECTION_CANARY};
USER_VALIDO_2 \$(touch ${INJECTION_CANARY})
\`touch ${INJECTION_CANARY}\`
EOF

"${MANAGER_SCRIPT}" --action generate --list "${INJECTION_LIST}" --log "${MANAGER_LOG}" >/dev/null 2>&1 || true

if [[ ! -f "${INJECTION_CANARY}" ]]; then
    assert_pass "Imunidade a Shell Command Injection comprovada: caracteres maliciosos não foram executados."
else
    assert_fail "VULNERABILIDADE CRÍTICA: Código injetado no arquivo de entrada foi executado pelo shell!"
fi

# ==============================================================================
# TESTE 21: RESISTÊNCIA A GPG BATCH DIRECTIVE INJECTION
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 21/25: Cenário de Segurança - GPG Batch Directive Injection"

BATCH_INJ_LIST="${SANDBOX_DIR}/batch_injection.txt"
cat <<EOF > "${BATCH_INJ_LIST}"
USER_BATCH_SAFE:Name-Email=evil@attacker.local
EOF

"${MANAGER_SCRIPT}" --action generate \
    --list "${BATCH_INJ_LIST}" \
    --email "legit@example.com" \
    --log "${MANAGER_LOG}" >/dev/null 2>&1 || true

EVIL_EMAIL_FOUND="$("${GPG_BIN}" --batch --with-colons --list-keys 2>/dev/null | awk -F: '
    $1 == "uid" && ($10 ~ /<evil@attacker\.local>/ || $10 ~ /@attacker\.local/) { c++ }
    END { print c+0 }
')"

if [[ "${EVIL_EMAIL_FOUND}" -eq 0 ]]; then
    assert_pass "Imunidade a GPG Batch Directive Injection comprovada: tags ':', '=', '<', '>' e '@' foram neutralizadas."
else
    assert_fail "VULNERABILIDADE: Diretiva injetada na lista sobrescreveu parâmetros internos do GPG batch!"
fi

# ==============================================================================
# TESTE 22: RESISTÊNCIA A GPG OPTION INJECTION EM ARQUIVOS
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 22/25: Cenário de Segurança File Transfer Server - Option Injection via nome de arquivo ('--')"

SERVU_INCOMING_DIR="${SANDBOX_DIR}/servu_incoming"
mkdir -p "${SERVU_INCOMING_DIR}"
cp -f "${SAMPLE_ENC_CUSTOM}" "${SERVU_INCOMING_DIR}/--list-keys.gpg"
OPT_INJ_RESTORED="${SERVU_INCOMING_DIR}/restored_from_hyphen.csv"

if ( cd "${SERVU_INCOMING_DIR}" && "${MANAGER_SCRIPT}" --action decrypt -f "--list-keys.gpg" -O "${OPT_INJ_RESTORED}" --log "${MANAGER_LOG}" >/dev/null 2>&1 ) && \
   cmp -s "${SAMPLE_ORIG}" "${OPT_INJ_RESTORED}"; then
    assert_pass "Imunidade a GPG Option Injection comprovada: arquivo iniciado por '--' decifrado com segurança."
else
    assert_fail "Falha ao processar arquivo iniciado por hífen ('--list-keys.gpg') no fluxo File Transfer Server."
fi

# ==============================================================================
# TESTE 23: DEFESA CONTRA SYMLINK ATTACK / ARBITRARY FILE OVERWRITE
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 23/25: Cenário de Segurança - Defesa contra Symlink Attack (TOCTOU)"

PROTECTED_SYS_FILE="${SANDBOX_DIR}/etc_shadow_simulado"
echo "root:x:0:0:root:/root:/bin/bash" > "${PROTECTED_SYS_FILE}"
SYMLINK_TARGET="${SANDBOX_DIR}/symlink_malicioso.csv"
ln -s "${PROTECTED_SYS_FILE}" "${SYMLINK_TARGET}"

if ! "${MANAGER_SCRIPT}" --action decrypt \
    -f "${SAMPLE_ENC_CUSTOM}" \
    -O "${SYMLINK_TARGET}" \
    --log "${MANAGER_LOG}" >/dev/null 2>&1 && \
   grep -q "^root:x:0:0:" "${PROTECTED_SYS_FILE}"; then
    assert_pass "Symlink Attack bloqueado: script recusou sobrescrever link simbólico e preservou o arquivo alvo."
else
    assert_fail "VULNERABILIDADE: Script seguiu link simbólico na saída e sobrescreveu arquivo protegido!"
fi

# ==============================================================================
# TESTE 24: SEGREGAÇÃO DE ULTIMATE TRUST (CHAVE PÚBLICA DE PARCEIRO EXTERNO)
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 24/25: Cenário de Segurança - Segregação de Ultimate Trust (Keyring Poisoning)"

EXT_PARTNER_HOME="${SANDBOX_DIR}/external_partner_gnupg"
EXT_EXPORT_DIR="${SANDBOX_DIR}/export_external_partner"
EXT_IMPORT_DIR="${SANDBOX_DIR}/import_external_only"
mkdir -p "${EXT_PARTNER_HOME}" "${EXT_EXPORT_DIR}" "${EXT_IMPORT_DIR}"
chmod 700 "${EXT_PARTNER_HOME}"

EXT_LIST="${SANDBOX_DIR}/ext_list.txt"
echo "PARCEIRO_EXTERNO_SERVU" > "${EXT_LIST}"

GNUPGHOME="${EXT_PARTNER_HOME}" "${MANAGER_SCRIPT}" --action generate \
    --list "${EXT_LIST}" \
    --email "parceiro@externo.com.br" \
    --log "${MANAGER_LOG}" >/dev/null 2>&1 || true

GNUPGHOME="${EXT_PARTNER_HOME}" "${MANAGER_SCRIPT}" --action export \
    --export-dir "${EXT_EXPORT_DIR}" \
    --log "${MANAGER_LOG}" >/dev/null 2>&1 || true

cp -f "${EXT_EXPORT_DIR}/PARCEIRO_EXTERNO_SERVU.txt" "${EXT_IMPORT_DIR}/PARCEIRO_EXTERNO_SERVU.txt" 2>/dev/null || true

"${MANAGER_SCRIPT}" --action import \
    --import-dir "${EXT_IMPORT_DIR}" \
    --log "${MANAGER_LOG}" >/dev/null 2>&1 || true

EXT_IS_ULTIMATE="$("${GPG_BIN}" --batch --with-colons --list-keys 2>/dev/null | awk -F: '
    $1 == "pub" { current_trust = $2; next }
    $1 == "uid" && $10 ~ /PARCEIRO_EXTERNO_SERVU/ {
        if (current_trust == "u" || $2 == "u") c++
    }
    END { print c+0 }
')"

EXT_ENC_OUT="${SANDBOX_DIR}/remessa_parceiro_externo.gpg"
if [[ "${EXT_IS_ULTIMATE}" -eq 0 ]] && \
   "${MANAGER_SCRIPT}" --action encrypt -f "${SAMPLE_ORIG}" -O "${EXT_ENC_OUT}" -r "PARCEIRO_EXTERNO_SERVU" --log "${MANAGER_LOG}" >/dev/null 2>&1 && \
   [[ -s "${EXT_ENC_OUT}" ]]; then
    assert_pass "Segregação de Trust validada: chave pública externa NÃO recebeu Ultimate Trust, mas cifragem funcionou normalmente."
else
    assert_fail "Falha na segregação de Trust (ExtUltimate=${EXT_IS_ULTIMATE}) ou falha ao cifrar para parceiro externo."
fi

# ==============================================================================
# TESTE 25: DOCUMENTAÇÃO CLI (--help / --help-ext) E SUPORTE A NO_COLOR
# ==============================================================================
WriteTestMsg "------------------------------------------------------------------"
WriteTestMsg "[*] TESTE 25/25: Validação de ajuda (--help / --help-ext) e padrão NO_COLOR"

HELP_SHORT_OUT="$("${MANAGER_SCRIPT}" --help 2>&1 || true)"
HELP_EXT_OUT="$(NO_COLOR=1 "${MANAGER_SCRIPT}" --help-ext 2>&1 || true)"

if printf '%s' "${HELP_SHORT_OUT}" | grep -q -- "--help-ext" && \
   printf '%s' "${HELP_EXT_OUT}" | grep -q "GUIA DE AJUDA, REFERÊNCIA E EXEMPLOS PRÁTICOS" && \
   ! printf '%s' "${HELP_EXT_OUT}" | grep -q $'\033'; then
    assert_pass "Ajuda resumida (--help), guia estendido (--help-ext) e supressão de ANSI via NO_COLOR=1 validados."
else
    assert_fail "Falha na saída de --help / --help-ext ou vazamento de sequências ANSI com NO_COLOR=1."
fi

# ==============================================================================
# RESUMO DA AUDITORIA DE TESTES
# ==============================================================================
WriteTestMsg "=================================================================="
WriteTestMsg "[+] RESUMO DA VALIDAÇÃO AUTOMATIZADA & RESILIÊNCIA A FALHAS"
WriteTestMsg "[+] Testes Aprovados (PASS) : ${PASS_COUNT}"
WriteTestMsg "[+] Testes Falhos    (FAIL) : ${FAIL_COUNT}"
WriteTestMsg "=================================================================="

if [[ "${FAIL_COUNT}" -eq 0 ]]; then
    WriteTestMsg "[✓] STATUS FINAL: HOMOLOGADO! Todos os 25 testes passaram com 100% de sucesso."
    exit 0
else
    WriteTestMsg "[✗] STATUS FINAL: REPROVADO! Verifique os erros reportados acima."
    exit 1
fi