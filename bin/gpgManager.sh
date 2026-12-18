#!/usr/bin/env bash
#
# gpgManager.sh
# Unified GPG Key Management & Cryptography Suite (v1.6.1 - ANSI Color TUI, Extended Help, Dual-Mode & Hardened File Transfer CLI)
# Auto-detects GnuPG 2.0.x, 2.2.x, 2.3.x, and 2.4.x+ engines (Oracle Linux / RHEL / Debian).
# Supports both Interactive Menu (TUI) with ANSI colors/prompts and CLI batch automation.
#

set -euo pipefail

# Hardening Global: garante que qualquer arquivo temporário ou de chave nasça com permissão restrita (600/700)
umask 077

# Isolamento de PATH para evitar sequestro de binários (PATH Hijacking)
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

# ==============================================================================
# 1. PALETA DE CORES ANSI E CONFIGURAÇÕES PADRÃO (DEFAULT CONFIGURATION)
# ==============================================================================

init_colors() {
    if [[ -n "${NO_COLOR:-}" || "${TERM:-}" == "dumb" ]]; then
        COLOR_RESET=""
        COLOR_BOLD=""
        COLOR_DIM=""
        COLOR_RED=""
        COLOR_GREEN=""
        COLOR_YELLOW=""
        COLOR_BLUE=""
        COLOR_MAGENTA=""
        COLOR_CYAN=""
        COLOR_WHITE=""
    else
        COLOR_RESET="\033[0m"
        COLOR_BOLD="\033[1m"
        COLOR_DIM="\033[2m"
        COLOR_RED="\033[31m"
        COLOR_GREEN="\033[32m"
        COLOR_YELLOW="\033[33m"
        COLOR_BLUE="\033[34m"
        COLOR_MAGENTA="\033[35m"
        COLOR_CYAN="\033[36m"
        COLOR_WHITE="\033[37m"
    fi
}

init_colors

DEFAULT_EMAIL="seuemail@seuprovedor.com.br"
DEFAULT_LISTA="nomes.txt"
DEFAULT_PRAZO="1y"
DEFAULT_KEY_TYPE="RSA"
DEFAULT_KEY_LENGTH="2048"
DEFAULT_EXPORT_DIR="chaves_exportar"
DEFAULT_IMPORT_DIR="chaves_importar"
DEFAULT_DIR_PERM="755"
DEFAULT_FILE_PERM="644"
DEFAULT_PRIV_FILE_PERM="600"
DEFAULT_LOG="${HOME}/.gnupg/logs/gpgManager.log"
DEFAULT_MAX_OUTPUT_BYTES="2147483648" # 2 GB (Proteção contra OpenPGP Zip Bomb)

EMAIL="${EMAIL:-${DEFAULT_EMAIL}}"
LISTA="${LISTA:-${DEFAULT_LISTA}}"
PRAZO="${PRAZO:-${DEFAULT_PRAZO}}"
KEY_TYPE="${KEY_TYPE:-${DEFAULT_KEY_TYPE}}"
KEY_LENGTH="${KEY_LENGTH:-${DEFAULT_KEY_LENGTH}}"
EXPORT_DIR="${EXPORT_DIR:-${DEFAULT_EXPORT_DIR}}"
IMPORT_DIR="${IMPORT_DIR:-${DEFAULT_IMPORT_DIR}}"
DIR_PERM="${DIR_PERM:-${DEFAULT_DIR_PERM}}"
FILE_PERM="${FILE_PERM:-${DEFAULT_FILE_PERM}}"
PRIV_FILE_PERM="${PRIV_FILE_PERM:-${DEFAULT_PRIV_FILE_PERM}}"
LOGACNGST="${LOGACNGST:-${DEFAULT_LOG}}"
MAX_OUTPUT_BYTES="${MAX_OUTPUT_BYTES:-${DEFAULT_MAX_OUTPUT_BYTES}}"

# Variáveis de controle para execução via CLI e Modo Interativo
CLI_ACTION=""
CLI_TARGET=""
DELETE_TARGET=""
EXPIRE_TARGET=""
FILE_IN=""
FILE_OUT=""
RECIPIENT=""
FORCE_YES=false
INTERACTIVE_SESSION=false

# Variáveis de estado do binário e versão do GnuPG
GPG_BIN="gpg"
GPG_VER_FULL=""
GPG_VER_MAJOR_MINOR=""
GPG_ENGINE=""           # "2.0" ou "2.2" (2.1, 2.2, 2.3, 2.4+)

# ==============================================================================
# 2. SISTEMA DE LOGS, SANITIZAÇÃO, ANTI-SYMLINK E LOCKING PADRONIZADO
# ==============================================================================

# Normaliza caminhos iniciados com '-' para './-' evitando Option Injection em dirname/basename/gpg
normalize_filepath() {
    local p="$1"
    if [[ "${p}" == -* ]]; then
        printf './%s' "${p}"
    else
        printf '%s' "${p}"
    fi
}

# Verifica se a execução atual está em modo interativo (TUI) e não foi forçada com --yes
is_interactive_mode() {
    [[ "${INTERACTIVE_SESSION}" == true && "${FORCE_YES}" != true ]]
}

# Limpa qualquer byte residual no stdin (ex: CR de CRLF ou teclas digitadas durante processamento)
flush_stdin() {
    while read -r -t 0.01 -n 10000 _ 2>/dev/null; do :; done
}

# Prompt de entrada seguro e imune a quebra de linha do readline (-p) em terminais estreitos
prompt_input() {
    local prompt_msg="$1"
    local __var_name="$2"
    local val=""
    flush_stdin
    printf '%b%s%b' "${COLOR_YELLOW}" "${prompt_msg}" "${COLOR_RESET}"
    read -r val
    val="${val%$'\r'}"
    printf -v "${__var_name}" '%s' "${val}"
}

# Prompt auxiliar padronizado de confirmação S/N com cores para o modo interativo
prompt_confirm() {
    local prompt_text="$1"
    local default_ans="${2:-N}"
    local answer=""

    if ! is_interactive_mode; then
        return 0
    fi

    flush_stdin
    printf '%b%s%b' "${COLOR_YELLOW}${COLOR_BOLD}" "${prompt_text}" "${COLOR_RESET}"
    read -r answer
    answer="${answer%$'\r'}"
    answer="${answer:-${default_ans}}"
    [[ "${answer}" =~ ^[sSyY]$ ]]
}

is_valid_octal_perm() {
    [[ "$1" =~ ^[0-7]{3,4}$ ]]
}

init_logging() {
    LOGACNGST="$(normalize_filepath "${LOGACNGST}")"
    local log_dir
    log_dir="$(dirname -- "${LOGACNGST}")"

    if [[ -L "${LOGACNGST}" || -L "${log_dir}" ]]; then
        printf '%b[ERROR] Alerta de Segurança: Caminho de log ou diretório é um link simbólico (%s)%b\n' "${COLOR_RED}" "${LOGACNGST}" "${COLOR_RESET}" >&2
        exit 1
    fi

    if ! mkdir -p -- "${log_dir}" 2>/dev/null; then
        printf '%b[ERROR] Falha ao criar diretório de log: %s%b\n' "${COLOR_RED}" "${log_dir}" "${COLOR_RESET}" >&2
        exit 1
    fi

    chmod 700 -- "${log_dir}" 2>/dev/null || true

    touch -- "${LOGACNGST}" 2>/dev/null || {
        printf '%b[ERROR] Falha ao inicializar arquivo de log: %s%b\n' "${COLOR_RED}" "${LOGACNGST}" "${COLOR_RESET}" >&2
        exit 1
    }
    chmod 600 -- "${LOGACNGST}" 2>/dev/null || true
}

# Sanitiza strings gerais para evitar GPG Batch Directive Injection (remove \r, \n, : e =)
sanitize_batch_field() {
    local raw="$1"
    printf '%s' "${raw}" | tr -d '\r\n' | sed 's/[:=]//g'
}

# Sanitiza estritamente o campo Name-Real removendo também '<', '>' e '@' para impedir falsificação de e-mail no UID
sanitize_name_field() {
    local raw="$1"
    printf '%s' "${raw}" | tr -d '\r\n' | sed 's/[:=<>@]//g'
}

WriteMessage() {
    local msg="$1"
    local timestamp
    timestamp="$(date '+%d/%m/%Y %H:%M:%S')"
    printf '%s %s\n' "${timestamp}" "${msg}" | tee -a -- "${LOGACNGST}"
}

error() {
    WriteMessage "[ERROR] $1, Processamento CANCELADO." >&2
}

abort() {
    error "$1"
    exit 1
}

pause_menu() {
    echo ""
    flush_stdin
    printf '%b[?] Pressione [ENTER] para voltar ao menu principal...%b' "${COLOR_CYAN}" "${COLOR_RESET}"
    read -r _
}

# Valida se um caminho de saída ou diretório pai não é um Symlink (Mitigação TOCTOU / Symlink Attack)
validate_safe_output_path() {
    local target_path
    target_path="$(normalize_filepath "$1")"
    local parent_dir
    parent_dir="$(dirname -- "${target_path}")"

    if [[ -L "${target_path}" ]]; then
        WriteMessage "  [✗] Alerta de Segurança: Destino '${target_path}' é um link simbólico (Symlink Attack bloqueado)!" >&2
        return 1
    fi
    if [[ -e "${parent_dir}" && -L "${parent_dir}" ]]; then
        WriteMessage "  [✗] Alerta de Segurança: Diretório pai '${parent_dir}' é um link simbólico!" >&2
        return 1
    fi
    return 0
}

# Adquire lock exclusivo no keyring para evitar corrupção em chamadas paralelas do File Transfer Server
acquire_keyring_lock() {
    if command -v flock >/dev/null 2>&1; then
        local lock_dir="${GNUPGHOME:-${HOME}/.gnupg}"
        mkdir -p -- "${lock_dir}" 2>/dev/null || true
        chmod 700 -- "${lock_dir}" 2>/dev/null || true
        exec 9>"${lock_dir}/.gpgManager.lock" 2>/dev/null || true
        flock -w 30 9 2>/dev/null || WriteMessage "  [!] Aviso: Timeout aguardando lock de concorrência do keyring."
    fi
}

# ==============================================================================
# 3. DETECÇÃO DE VERSÃO E HELPERS CENTRALIZADOS DE KEYRING (DRY / MODULAR)
# ==============================================================================

detect_gpg_version() {
    if ! command -v "${GPG_BIN}" >/dev/null 2>&1; then
        abort "Binário '${GPG_BIN}' não encontrado no PATH seguro do sistema"
    fi

    GPG_VER_FULL="$("${GPG_BIN}" --version | head -n 1 | awk '{print $3}')"
    GPG_VER_MAJOR_MINOR="$(echo "${GPG_VER_FULL}" | awk -F. '{print $1"."$2}')"

    case "${GPG_VER_MAJOR_MINOR}" in
        2.0)
            GPG_ENGINE="2.0"
            ;;
        2.1|2.2|2.3|2.4|2.5)
            GPG_ENGINE="2.2"
            ;;
        *)
            if [[ "${GPG_VER_MAJOR_MINOR}" =~ ^(1\.|2\.0) ]]; then
                GPG_ENGINE="2.0"
            else
                GPG_ENGINE="2.2"
            fi
            ;;
    esac
}

validate_key_params() {
    local ktype="${KEY_TYPE^^}"
    case "${ktype}" in
        RSA)
            case "${KEY_LENGTH}" in
                2048|3072|4096) ;;
                *)
                    WriteMessage "  [✗] Erro: Tamanho de chave RSA inválido ('${KEY_LENGTH}'). Use 2048, 3072 ou 4096." >&2
                    return 1
                    ;;
            esac
            ;;
        ED25519)
            if [[ "${GPG_ENGINE}" == "2.0" ]]; then
                WriteMessage "  [✗] Erro: O algoritmo Ed25519/Cv25519 requer GnuPG 2.1 ou superior (Detectado: ${GPG_VER_FULL})." >&2
                WriteMessage "      Utilize RSA (2048, 3072 ou 4096 bits) para este ambiente." >&2
                return 1
            fi
            ;;
        *)
            WriteMessage "  [✗] Erro: Tipo de chave não suportado ('${KEY_TYPE}'). Use RSA ou ED25519." >&2
            return 1
            ;;
    esac
    return 0
}

# Coleta metadados primários no formato "FPR:UID" (scope: "public" | "secret", sanitize_uid: "true" | "false")
gpg_collect_primary_keys() {
    local scope="${1:-public}"
    local sanitize_uid="${2:-false}"
    local list_flag="--list-keys"
    local record_tag="pub"
    local sub_tag="sub"

    if [[ "${scope}" == "secret" ]]; then
        list_flag="--list-secret-keys"
        record_tag="sec"
        sub_tag="ssb"
    fi

    LC_ALL=C "${GPG_BIN}" --batch --with-colons "${list_flag}" --fingerprint 2>/dev/null | awk -F: -v rtag="${record_tag}" -v stag="${sub_tag}" -v clean="${sanitize_uid}" '
        function format_uid(raw_u,    parts, tmp) {
            if (clean == "true") {
                split(raw_u, parts, " <");
                tmp = parts[1];
                gsub(/[^a-zA-Z0-9_-]/, "", tmp);
                return (tmp != "" ? tmp : "Sem_UID");
            }
            return (raw_u != "" ? raw_u : "Sem_UID");
        }
        BEGIN { is_primary = 0; fpr = ""; uid = "Sem_UID"; }
        $1 == rtag {
            if (fpr != "") print fpr ":" uid;
            is_primary = 1; fpr = ""; uid = "Sem_UID"; next;
        }
        $1 == stag { is_primary = 0; next; }
        $1 == "fpr" && is_primary == 1 && fpr == "" { fpr = $10; next; }
        $1 == "uid" && is_primary == 1 && uid == "Sem_UID" {
            uid = format_uid($10);
        }
        END { if (fpr != "") print fpr ":" uid; }
    '
}

# Resolve uma consulta (número de índice, FPR parcial/completo ou UID) contra uma lista "FPR:UID"
resolve_key_from_list() {
    local query="$1"
    shift
    local items=("$@")

    if [[ "${query}" =~ ^[0-9]+$ ]] && (( query >= 1 && query <= ${#items[@]} )); then
        local idx=$((query - 1))
        printf '%s' "${items[$idx]}"
        return 0
    fi

    for item in "${items[@]}"; do
        local k_fpr="${item%%:*}"
        local k_uid="${item#*:}"
        if [[ "${k_fpr,,}" == *"${query,,}"* || "${k_uid,,}" == *"${query,,}"* ]]; then
            printf '%s' "${item}"
            return 0
        fi
    done

    return 1
}

# ==============================================================================
# 4. MÓDULO 1: GERAÇÃO DE CHAVES EM MASSA (RSA / ED25519)
# ==============================================================================

func_generate_keys() {
    local generated_count=0
    local fail_count=0

    if is_interactive_mode; then
        echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
        echo -e "${COLOR_BOLD}              ASSISTENTE DE GERAÇÃO DE CHAVES EM MASSA            ${COLOR_RESET}"
        echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
        prompt_input "[?] Informe o arquivo de lista de nomes ou aperte <Enter> para seguir com o padrao [${LISTA}]: " input_lista
        LISTA="${input_lista:-${LISTA}}"
    fi

    LISTA="$(normalize_filepath "${LISTA}")"

    if [[ ! -f "${LISTA}" || -L "${LISTA}" ]]; then
        WriteMessage "  [✗] Erro: Arquivo de lista '${LISTA}' não encontrado ou é um link simbólico inválido!" >&2
        return 1
    fi

    if ! validate_key_params; then
        return 1
    fi

    if is_interactive_mode; then
        local valid_entries=()
        while IFS= read -r raw_line || [[ -n "${raw_line}" ]]; do
            local trimmed="${raw_line#"${raw_line%%[![:space:]]*}"}"
            trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
            if [[ -n "${trimmed}" && ! "${trimmed}" =~ ^# ]]; then
                local clean_entry
                clean_entry="$(sanitize_name_field "${trimmed}")"
                [[ -n "${clean_entry}" ]] && valid_entries+=("${clean_entry}")
            fi
        done < "${LISTA}"

        if [[ ${#valid_entries[@]} -eq 0 ]]; then
            WriteMessage "  [!] Nenhuma entrada válida encontrada no arquivo '${LISTA}'."
            return 0
        fi

        echo -e "${COLOR_CYAN}------------------------------------------------------------------${COLOR_RESET}"
        echo -e "${COLOR_BOLD}[+] Pré-visualização da Geração:${COLOR_RESET}"
        echo -e "    • Arquivo de lista : ${COLOR_YELLOW}${LISTA}${COLOR_RESET}"
        echo -e "    • Entradas válidas : ${COLOR_GREEN}${#valid_entries[@]} registro(s)${COLOR_RESET}"
        echo -e "    • Algoritmo        : ${COLOR_YELLOW}${KEY_TYPE^^} (${KEY_LENGTH} bits)${COLOR_RESET}"
        echo -e "    • E-mail associado : ${COLOR_YELLOW}${EMAIL}${COLOR_RESET}"
        echo -e "    • Prazo de validade: ${COLOR_YELLOW}${PRAZO}${COLOR_RESET}"
        echo -e "${COLOR_CYAN}------------------------------------------------------------------${COLOR_RESET}"
        local preview_idx=1
        for entry in "${valid_entries[@]}"; do
            printf "    [%2d] %s <%s>\n" "${preview_idx}" "${entry}" "${EMAIL}"
            preview_idx=$((preview_idx + 1))
        done
        echo -e "${COLOR_CYAN}------------------------------------------------------------------${COLOR_RESET}"

        if ! prompt_confirm "[?] Confirma a geração de ${#valid_entries[@]} par(es) de chaves? (s/N): " "N"; then
            WriteMessage "[!] Geração de chaves cancelada pelo usuário."
            return 0
        fi
    fi

    acquire_keyring_lock

    local safe_email
    safe_email="$(sanitize_batch_field "${EMAIL}")"

    WriteMessage "=================================================="
    WriteMessage "[+] Iniciando geração em massa de chaves GPG..."
    WriteMessage "[+] Motor GnuPG detectado : ${GPG_VER_FULL} (Modo ${GPG_ENGINE}.x)"
    WriteMessage "[+] Algoritmo configurado : ${KEY_TYPE^^} ${KEY_LENGTH} bits"
    WriteMessage "[+] Arquivo de lista      : ${LISTA}"
    WriteMessage "[+] E-mail padrão         : ${safe_email}"
    WriteMessage "[+] Validade (Prazo)      : ${PRAZO}"
    WriteMessage "[+] Log de execução       : ${LOGACNGST}"
    WriteMessage "=================================================="

    if [[ -r /proc/sys/kernel/random/entropy_avail ]]; then
        local avail_entropy
        avail_entropy="$(cat /proc/sys/kernel/random/entropy_avail 2>/dev/null || echo 1024)"
        if (( avail_entropy < 256 )); then
            WriteMessage "  [!] Aviso: Baixa entropia no kernel (${avail_entropy} bits). A geração pode sofrer lentidão (verifique rngd)."
        fi
    fi

    while IFS= read -r NOME || [[ -n "${NOME}" ]]; do
        NOME_LIMPO="${NOME#"${NOME%%[![:space:]]*}"}"
        NOME_LIMPO="${NOME_LIMPO%"${NOME_LIMPO##*[![:space:]]}"}"

        if [[ -z "${NOME_LIMPO}" || "${NOME_LIMPO}" =~ ^# ]]; then
            continue
        fi

        local safe_nome
        safe_nome="$(sanitize_name_field "${NOME_LIMPO}")"

        if [[ -z "${safe_nome}" ]]; then
            continue
        fi

        WriteMessage "--------------------------------------------------"
        WriteMessage "[*] Processando geração para: ${safe_nome}"

        local gpg_args=(--batch --no-tty)
        if [[ "${GPG_ENGINE}" == "2.2" ]]; then
            gpg_args+=(--pinentry-mode loopback)
        fi
        gpg_args+=(--gen-key)

        local gen_script=""
        if [[ "${KEY_TYPE^^}" == "ED25519" ]]; then
            gen_script=$(cat <<EOF
Key-Type: ed25519
Key-Usage: sign
Subkey-Type: cv25519
Subkey-Usage: encrypt
Name-Real: ${safe_nome}
Name-Email: ${safe_email}
Expire-Date: ${PRAZO}
Preferences: SHA512 SHA384 SHA256 AES256 AES192 AES ZLIB BZIP2 ZIP Uncompressed
%no-protection
%commit
EOF
)
        else
            gen_script=$(cat <<EOF
Key-Type: RSA
Key-Length: ${KEY_LENGTH}
Key-Usage: sign
Subkey-Type: RSA
Subkey-Length: ${KEY_LENGTH}
Subkey-Usage: encrypt
Name-Real: ${safe_nome}
Name-Email: ${safe_email}
Expire-Date: ${PRAZO}
Preferences: SHA512 SHA384 SHA256 AES256 AES192 AES ZLIB BZIP2 ZIP Uncompressed
%no-protection
%commit
EOF
)
        fi

        if "${GPG_BIN}" "${gpg_args[@]}" <<< "${gen_script}" 2>/dev/null; then
            WriteMessage "  [✓] Chave gerada com sucesso para: ${safe_nome}"
            generated_count=$((generated_count + 1))
        else
            WriteMessage "  [✗] Erro ao gerar chave para: ${safe_nome}" >&2
            fail_count=$((fail_count + 1))
        fi

    done < "${LISTA}"

    WriteMessage "=================================================="
    WriteMessage "[+] Processo de geração concluído!"
    WriteMessage "[+] Total de pares de chaves gerados : ${generated_count}"
    WriteMessage "[+] Total de falhas na geração       : ${fail_count}"
    WriteMessage "=================================================="
}

# ==============================================================================
# 5. MÓDULO 2: EXPORTAÇÃO DE CHAVES (2.0.x & 2.2.x) COM ESCRITA ATÔMICA
# ==============================================================================

func_export_keys() {
    local exported_count=0
    local fail_count=0

    if is_interactive_mode; then
        echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
        echo -e "${COLOR_BOLD}             ASSISTENTE DE EXPORTAÇÃO DE CHAVES GPG               ${COLOR_RESET}"
        echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
        prompt_input "[?] Informe o diretório de destino para exportação ou aperte <Enter> para seguir com o padrao [${EXPORT_DIR}]: " input_exp_dir
        EXPORT_DIR="${input_exp_dir:-${EXPORT_DIR}}"
    fi

    EXPORT_DIR="$(normalize_filepath "${EXPORT_DIR}")"

    if [[ -L "${EXPORT_DIR}" ]]; then
        WriteMessage "  [✗] Alerta de Segurança: Diretório de exportação '${EXPORT_DIR}' é um link simbólico!" >&2
        return 1
    fi

    if [[ -d "${EXPORT_DIR}" && ! -w "${EXPORT_DIR}" ]]; then
        WriteMessage "  [✗] Erro: Diretório de destino '${EXPORT_DIR}' não possui permissão de escrita (Read-Only)!" >&2
        return 1
    fi

    if is_interactive_mode; then
        local total_sec_available
        total_sec_available="$("${GPG_BIN}" --batch --with-colons --list-secret-keys 2>/dev/null | awk -F: '$1 == "sec" {c++} END {print c+0}')"

        echo -e "${COLOR_CYAN}------------------------------------------------------------------${COLOR_RESET}"
        echo -e "${COLOR_BOLD}[+] Resumo da Exportação:${COLOR_RESET}"
        echo -e "    • Pares detectados no keyring : ${COLOR_GREEN}${total_sec_available}${COLOR_RESET}"
        echo -e "    • Diretório de destino        : ${COLOR_YELLOW}${EXPORT_DIR}/${COLOR_RESET}"
        echo -e "    • Padrão de saída             : <NOME>.txt (${FILE_PERM}) e <NOME>.asc (${PRIV_FILE_PERM})"
        echo -e "${COLOR_CYAN}------------------------------------------------------------------${COLOR_RESET}"

        if [[ "${total_sec_available}" -eq 0 ]]; then
            WriteMessage "  [!] Nenhuma chave privada localizada no chaveiro para exportação."
            return 0
        fi

        if ! prompt_confirm "[?] Confirma a exportação de ${total_sec_available} par(es) de chaves para '${EXPORT_DIR}/'? (s/N): " "N"; then
            WriteMessage "[!] Exportação de chaves cancelada pelo usuário."
            return 0
        fi
    fi

    if ! mkdir -p -- "${EXPORT_DIR}" 2>/dev/null; then
        WriteMessage "  [✗] Falha ao criar o diretório de destino '${EXPORT_DIR}'" >&2
        return 1
    fi

    if [[ ! -w "${EXPORT_DIR}" ]]; then
        WriteMessage "  [✗] Erro: Sem permissão de escrita no diretório '${EXPORT_DIR}'" >&2
        return 1
    fi

    chmod "${DIR_PERM}" -- "${EXPORT_DIR}" 2>/dev/null || true

    WriteMessage "=================================================="
    WriteMessage "[+] Iniciando exportação em massa de chaves GPG..."
    WriteMessage "[+] Motor GnuPG detectado : ${GPG_VER_FULL} (Modo ${GPG_ENGINE}.x)"
    WriteMessage "[+] Diretório destino     : ${EXPORT_DIR}/ (Perm: ${DIR_PERM})"
    WriteMessage "[+] Permissão Pública     : ${FILE_PERM} (.txt)"
    WriteMessage "[+] Permissão Privada     : ${PRIV_FILE_PERM} (.asc - Hardened)"
    WriteMessage "[+] Log de execução       : ${LOGACNGST}"
    WriteMessage "=================================================="
    WriteMessage "[+] Iniciando a leitura do chaveiro GPG..."

    declare -A seen_names=()

    while IFS=":" read -r KEY_ID KEY_NAME; do
        if [[ -z "${KEY_ID}" || -z "${KEY_NAME}" ]]; then
            continue
        fi

        local base_name="${KEY_NAME}"
        if [[ -n "${seen_names[${KEY_NAME}]:-}" ]]; then
            base_name="${KEY_NAME}_${KEY_ID}"
            WriteMessage "  [!] UID duplicado detectado ('${KEY_NAME}'). Diferenciando arquivo como: ${base_name}"
        fi
        seen_names["${KEY_NAME}"]=1

        local pub_file="${EXPORT_DIR}/${base_name}.txt"
        local priv_file="${EXPORT_DIR}/${base_name}.asc"
        local pub_ok=false
        local priv_ok=false

        WriteMessage "--------------------------------------------------"
        WriteMessage "[*] Processando: ${base_name} (ID: ${KEY_ID})"

        if validate_safe_output_path "${pub_file}"; then
            local tmp_pub
            tmp_pub="$(mktemp "${EXPORT_DIR}/.gpg_pub_XXXXXX")"
            if "${GPG_BIN}" --batch --yes --armor --export -- "${KEY_ID}" > "${tmp_pub}" 2>/dev/null && [[ -s "${tmp_pub}" ]]; then
                chmod "${FILE_PERM}" -- "${tmp_pub}" 2>/dev/null || true
                mv -f -- "${tmp_pub}" "${pub_file}"
                WriteMessage "  [✓] Pública exportada : ${pub_file} (${FILE_PERM})"
                pub_ok=true
            else
                rm -f -- "${tmp_pub}" 2>/dev/null || true
                WriteMessage "  [✗] Erro ao exportar pública para ${base_name}" >&2
            fi
        fi

        if validate_safe_output_path "${priv_file}"; then
            local tmp_priv
            tmp_priv="$(mktemp "${EXPORT_DIR}/.gpg_priv_XXXXXX")"
            chmod "${PRIV_FILE_PERM}" -- "${tmp_priv}" 2>/dev/null || true

            local export_sec_args=(--batch --yes --armor)
            if [[ "${GPG_ENGINE}" == "2.2" ]]; then
                export_sec_args+=(--pinentry-mode loopback)
            fi
            export_sec_args+=(--export-secret-keys -- "${KEY_ID}")

            if ( "${GPG_BIN}" "${export_sec_args[@]}" > "${tmp_priv}" 2>/dev/null || \
                 "${GPG_BIN}" --batch --yes --armor --export-secret-keys -- "${KEY_ID}" > "${tmp_priv}" 2>/dev/null ) && [[ -s "${tmp_priv}" ]]; then
                chmod "${PRIV_FILE_PERM}" -- "${tmp_priv}" 2>/dev/null || true
                mv -f -- "${tmp_priv}" "${priv_file}"
                WriteMessage "  [✓] Privada exportada : ${priv_file} (${PRIV_FILE_PERM})"
                priv_ok=true
            else
                rm -f -- "${tmp_priv}" "${priv_file}" 2>/dev/null || true
                WriteMessage "  [✗] Erro/Aviso ao exportar privada para ${base_name}" >&2
            fi
        fi

        if [[ "${pub_ok}" = true || "${priv_ok}" = true ]]; then
            exported_count=$((exported_count + 1))
        else
            fail_count=$((fail_count + 1))
        fi

    done < <("${GPG_BIN}" --list-secret-keys --with-colons 2>/dev/null | awk -F: '
        BEGIN { keyid = ""; }
        $1 == "sec" || $1 == "pub" {
            keyid = $5;
            if (keyid == "") keyid = $10;
        }
        $1 == "uid" && keyid != "" {
            full_uid = $10;
            split(full_uid, parts, " <");
            name = parts[1];
            gsub(/[^a-zA-Z0-9_-]/, "", name);
            if (name != "") {
                print keyid ":" name;
                keyid = "";
            }
        }
    ')

    WriteMessage "=================================================="
    WriteMessage "[+] Processo de exportação finalizado!"
    WriteMessage "[+] Total de pares de chaves exportados : ${exported_count}"
    WriteMessage "[+] Total de falhas na exportação       : ${fail_count}"
    WriteMessage "[+] Arquivos salvos em                  : ${EXPORT_DIR}/"
    WriteMessage "=================================================="
}

# ==============================================================================
# 6. MÓDULO 3: IMPORTAÇÃO E ULTIMATE TRUST SEGREGADO (2.0.x & 2.2.x)
# ==============================================================================

func_import_keys() {
    local imported_pub_count=0
    local imported_priv_count=0
    local trust_updated_count=0

    if is_interactive_mode; then
        echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
        echo -e "${COLOR_BOLD}             ASSISTENTE DE IMPORTAÇÃO DE CHAVES GPG               ${COLOR_RESET}"
        echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
        prompt_input "[?] Informe o diretório de origem para importação ou aperte <Enter> para seguir com o padrao [${IMPORT_DIR}]: " input_imp_dir
        IMPORT_DIR="${input_imp_dir:-${IMPORT_DIR}}"
    fi

    IMPORT_DIR="$(normalize_filepath "${IMPORT_DIR}")"

    if [[ ! -d "${IMPORT_DIR}" || -L "${IMPORT_DIR}" ]]; then
        WriteMessage "  [✗] Erro: Diretório de origem '${IMPORT_DIR}' não existe ou é um link simbólico!" >&2
        return 1
    fi

    shopt -s nullglob
    local pub_files=("${IMPORT_DIR}"/*.txt)
    local priv_files=("${IMPORT_DIR}"/*.asc)
    shopt -u nullglob

    if [[ ${#pub_files[@]} -eq 0 && ${#priv_files[@]} -eq 0 ]]; then
        WriteMessage "  [✗] Nenhum arquivo .txt ou .asc encontrado em '${IMPORT_DIR}'" >&2
        return 1
    fi

    if is_interactive_mode; then
        echo -e "${COLOR_CYAN}------------------------------------------------------------------${COLOR_RESET}"
        echo -e "${COLOR_BOLD}[+] Arquivos localizados em '${IMPORT_DIR}/':${COLOR_RESET}"
        echo -e "    • Chaves Públicas (*.txt) : ${COLOR_GREEN}${#pub_files[@]} arquivo(s)${COLOR_RESET}"
        echo -e "    • Chaves Privadas (*.asc) : ${COLOR_GREEN}${#priv_files[@]} arquivo(s)${COLOR_RESET}"
        echo -e "    • Política de Confiança   : Ultimate Trust aplicado apenas às chaves próprias (.asc)"
        echo -e "${COLOR_CYAN}------------------------------------------------------------------${COLOR_RESET}"

        if ! prompt_confirm "[?] Confirma a importação destes arquivos para o chaveiro? (s/N): " "N"; then
            WriteMessage "[!] Importação de chaves cancelada pelo usuário."
            return 0
        fi
    fi

    acquire_keyring_lock

    WriteMessage "=================================================="
    WriteMessage "[+] Iniciando importação em massa de chaves GPG..."
    WriteMessage "[+] Motor GnuPG detectado : ${GPG_VER_FULL} (Modo ${GPG_ENGINE}.x)"
    WriteMessage "[+] Diretório origem      : ${IMPORT_DIR}/"
    WriteMessage "[+] Log de execução       : ${LOGACNGST}"
    WriteMessage "=================================================="

    WriteMessage "--------------------------------------------------"
    WriteMessage "[+] 1/3. Importando CHAVES PÚBLICAS (*.txt)..."
    for file in "${pub_files[@]}"; do
        local filename
        filename="$(basename -- "${file}")"
        WriteMessage "[*] Processando pública: ${filename}"

        if [[ ! -L "${file}" ]] && "${GPG_BIN}" --batch --yes --import -- "${file}" 2>/dev/null; then
            WriteMessage "  [✓] Pública importada com sucesso : ${filename}"
            imported_pub_count=$((imported_pub_count + 1))
        else
            WriteMessage "  [✗] Falha ao importar chave pública: ${filename}" >&2
        fi
    done

    WriteMessage "--------------------------------------------------"
    WriteMessage "[+] 2/3. Importando CHAVES PRIVADAS (*.asc)..."
    for file in "${priv_files[@]}"; do
        local filename
        filename="$(basename -- "${file}")"
        WriteMessage "[*] Processando privada: ${filename}"

        local import_priv_ok=false
        if [[ ! -L "${file}" ]]; then
            if [[ "${GPG_ENGINE}" == "2.2" ]]; then
                if "${GPG_BIN}" --batch --yes --pinentry-mode loopback --import -- "${file}" 2>/dev/null; then
                    import_priv_ok=true
                fi
            else
                if "${GPG_BIN}" --batch --yes --import -- "${file}" 2>/dev/null; then
                    import_priv_ok=true
                fi
            fi
        fi

        if [[ "${import_priv_ok}" = true ]]; then
            WriteMessage "  [✓] Privada importada com sucesso : ${filename}"
            imported_priv_count=$((imported_priv_count + 1))
        else
            WriteMessage "  [✗] Falha ao importar chave privada: ${filename}" >&2
        fi
    done

    WriteMessage "--------------------------------------------------"
    WriteMessage "[+] 3/3. Aplicando Ultimate Trust exclusivamente às chaves próprias (secret-keys)..."

    while IFS=":" read -r fingerprint _; do
        if [[ -n "${fingerprint}" ]]; then
            if echo "${fingerprint}:6:" | "${GPG_BIN}" --batch --yes --import-ownertrust 2>/dev/null; then
                WriteMessage "  [✓] Trust aplicado para chave própria FPR: ${fingerprint}"
                trust_updated_count=$((trust_updated_count + 1))
            else
                WriteMessage "  [✗] Falha ao aplicar trust para FPR: ${fingerprint}" >&2
            fi
        fi
    done < <(gpg_collect_primary_keys "secret" "false" || true)

    "${GPG_BIN}" --batch --check-trustdb 2>/dev/null || true

    WriteMessage "  [✓] Nível de confiança Ultimate configurado para ${trust_updated_count} chave(s) própria(s)."
    WriteMessage "=================================================="
    WriteMessage "[+] Processo de importação e trust concluído!"
    WriteMessage "[+] Total de chaves públicas importadas : ${imported_pub_count}"
    WriteMessage "[+] Total de chaves privadas importadas : ${imported_priv_count}"
    WriteMessage "[+] Total de chaves com Ultimate Trust  : ${trust_updated_count}"
    WriteMessage "=================================================="
}

# ==============================================================================
# 7. MÓDULO 4: OPERAÇÕES CRIPTOGRÁFICAS (ENCRYPT, DECRYPT & INSPECT - HARDENED)
# ==============================================================================

func_encrypt_file() {
    local raw_source="${1:-${FILE_IN}}"
    local raw_target="${2:-${FILE_OUT}}"
    local target_recipient="${3:-${RECIPIENT}}"

    if [[ -z "${raw_source}" ]] && is_interactive_mode; then
        prompt_input "[?] Informe o caminho do arquivo a ser CRIPTOGRAFADO: " raw_source
    fi

    if [[ -z "${raw_source}" ]]; then
        WriteMessage "  [✗] Erro: Arquivo de origem não informado." >&2
        return 1
    fi

    local source_file
    source_file="$(normalize_filepath "${raw_source}")"

    if [[ ! -f "${source_file}" || -L "${source_file}" ]]; then
        WriteMessage "  [✗] Erro: Arquivo de origem não encontrado ou é link simbólico: '${source_file}'" >&2
        return 1
    fi

    local target_out
    if [[ -z "${raw_target}" ]]; then
        local suggested_out="${source_file}.gpg"
        if is_interactive_mode; then
            prompt_input "[?] Informe o arquivo de saída cifrado [${suggested_out}]: " input_target_out
            target_out="$(normalize_filepath "${input_target_out:-${suggested_out}}")"
        else
            target_out="${suggested_out}"
        fi
    else
        target_out="$(normalize_filepath "${raw_target}")"
    fi

    if ! validate_safe_output_path "${target_out}"; then
        return 1
    fi

    if [[ -z "${target_recipient}" ]]; then
        local recipients_list=()
        while IFS= read -r line; do
            [[ -n "${line}" ]] && recipients_list+=("${line}")
        done < <(gpg_collect_primary_keys "public" "false")

        if [[ ${#recipients_list[@]} -eq 0 ]]; then
            WriteMessage "  [✗] Nenhuma chave pública encontrada no chaveiro para criptografia." >&2
            return 1
        fi

        echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
        echo -e "${COLOR_BOLD}        CHAVES PÚBLICAS DISPONÍVEIS PARA CRIPTOGRAFIA             ${COLOR_RESET}"
        echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
        local i=1
        for item in "${recipients_list[@]}"; do
            local k_fpr="${item%%:*}"
            local k_uid="${item#*:}"
            printf "  [%2d] Destinatário: %b%s%b | FPR: %b%s%b\n" "${i}" "${COLOR_GREEN}" "${k_uid}" "${COLOR_RESET}" "${COLOR_CYAN}" "${k_fpr}" "${COLOR_RESET}"
            i=$((i + 1))
        done
        echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
        prompt_input "[?] Digite o NÚMERO, NOME/UID ou FPR do destinatário: " target_recipient

        if [[ -z "${target_recipient}" ]]; then
            WriteMessage "[!] Criptografia cancelada pelo usuário."
            return 0
        fi

        if [[ "${target_recipient}" =~ ^[0-9]+$ ]] && (( target_recipient >= 1 && target_recipient <= ${#recipients_list[@]} )); then
            local idx=$((target_recipient - 1))
            local chosen="${recipients_list[$idx]}"
            target_recipient="${chosen%%:*}"
        fi
    fi

    if is_interactive_mode; then
        echo -e "${COLOR_CYAN}------------------------------------------------------------------${COLOR_RESET}"
        echo -e "${COLOR_BOLD}[+] Confirmação de Criptografia:${COLOR_RESET}"
        echo -e "    • Arquivo Origem  : ${COLOR_YELLOW}${source_file}${COLOR_RESET}"
        echo -e "    • Arquivo Destino : ${COLOR_YELLOW}${target_out}${COLOR_RESET}"
        echo -e "    • Destinatário    : ${COLOR_GREEN}${target_recipient}${COLOR_RESET}"
        echo -e "${COLOR_CYAN}------------------------------------------------------------------${COLOR_RESET}"
        if ! prompt_confirm "[?] Deseja prosseguir com a criptografia? (S/n): " "S"; then
            WriteMessage "[!] Criptografia cancelada pelo usuário."
            return 0
        fi
    fi

    acquire_keyring_lock

    WriteMessage "=================================================="
    WriteMessage "[+] Iniciando Criptografia de Arquivo..."
    WriteMessage "[+] Arquivo Origem    : ${source_file}"
    WriteMessage "[+] Arquivo Destino   : ${target_out}"
    WriteMessage "[+] Destinatário      : ${target_recipient}"
    WriteMessage "--------------------------------------------------"

    local out_dir
    out_dir="$(dirname -- "${target_out}")"
    mkdir -p -- "${out_dir}" 2>/dev/null || true

    local tmp_enc
    tmp_enc="$(mktemp "${out_dir}/.gpg_enc_XXXXXX")"

    if "${GPG_BIN}" --batch --yes --trust-model always --cipher-algo AES256 --output "${tmp_enc}" --encrypt --recipient "${target_recipient}" -- "${source_file}" 2>/dev/null && [[ -s "${tmp_enc}" ]]; then
        chmod "${FILE_PERM}" -- "${tmp_enc}" 2>/dev/null || true
        mv -f -- "${tmp_enc}" "${target_out}"
        WriteMessage "  [✓] Arquivo criptografado com sucesso : ${target_out} (${FILE_PERM})"
        WriteMessage "=================================================="
        return 0
    else
        rm -f -- "${tmp_enc}" 2>/dev/null || true
        WriteMessage "  [✗] Falha ao criptografar arquivo para o destinatário '${target_recipient}'" >&2
        return 1
    fi
}

func_decrypt_file() {
    local raw_source="${1:-${FILE_IN}}"
    local raw_target="${2:-${FILE_OUT}}"

    if [[ -z "${raw_source}" ]] && is_interactive_mode; then
        prompt_input "[?] Informe o caminho do arquivo cifrado a ser DESCRIPTOGRAFADO: " raw_source
    fi

    if [[ -z "${raw_source}" ]]; then
        WriteMessage "  [✗] Erro: Arquivo cifrado não informado." >&2
        return 1
    fi

    local source_file
    source_file="$(normalize_filepath "${raw_source}")"

    if [[ ! -f "${source_file}" || -L "${source_file}" ]]; then
        WriteMessage "  [✗] Erro: Arquivo cifrado não encontrado ou é link simbólico: '${source_file}'" >&2
        return 1
    fi

    local target_out
    if [[ -z "${raw_target}" ]]; then
        local suggested_dec=""
        if [[ "${source_file}" =~ \.gpg$ ]]; then
            suggested_dec="${source_file%.gpg}"
        elif [[ "${source_file}" =~ \.asc$ ]]; then
            suggested_dec="${source_file%.asc}"
        else
            suggested_dec="${source_file}.decrypted"
        fi

        if is_interactive_mode; then
            prompt_input "[?] Informe o arquivo de saída descriptografado [${suggested_dec}]: " input_dec_out
            target_out="$(normalize_filepath "${input_dec_out:-${suggested_dec}}")"
        else
            target_out="${suggested_dec}"
        fi
    else
        target_out="$(normalize_filepath "${raw_target}")"
    fi

    if ! validate_safe_output_path "${target_out}"; then
        return 1
    fi

    if is_interactive_mode; then
        echo -e "${COLOR_CYAN}------------------------------------------------------------------${COLOR_RESET}"
        echo -e "${COLOR_BOLD}[+] Confirmação de Descriptografia:${COLOR_RESET}"
        echo -e "    • Arquivo Cifrado : ${COLOR_YELLOW}${source_file}${COLOR_RESET}"
        echo -e "    • Arquivo Destino : ${COLOR_YELLOW}${target_out}${COLOR_RESET}"
        echo -e "${COLOR_CYAN}------------------------------------------------------------------${COLOR_RESET}"
        if ! prompt_confirm "[?] Deseja prosseguir com a descriptografia? (S/n): " "S"; then
            WriteMessage "[!] Descriptografia cancelada pelo usuário."
            return 0
        fi
    fi

    WriteMessage "=================================================="
    WriteMessage "[+] Iniciando Descriptografia de Arquivo..."
    WriteMessage "[+] Arquivo Cifrado   : ${source_file}"
    WriteMessage "[+] Arquivo Destino   : ${target_out}"
    WriteMessage "--------------------------------------------------"

    local out_dir
    out_dir="$(dirname -- "${target_out}")"
    mkdir -p -- "${out_dir}" 2>/dev/null || true

    local tmp_out
    tmp_out="$(mktemp "${out_dir}/.gpg_dec_XXXXXX")"
    chmod "${PRIV_FILE_PERM}" -- "${tmp_out}" 2>/dev/null || true

    local status_file
    status_file="$(mktemp "${TMPDIR:-/tmp}/gpg_dec_status_XXXXXX")"

    local decrypt_args=(--batch --yes --status-fd 3)
    if [[ "${GPG_ENGINE}" == "2.2" ]]; then
        decrypt_args+=(--pinentry-mode loopback --max-output "${MAX_OUTPUT_BYTES}")
    fi
    decrypt_args+=(--output "${tmp_out}" --decrypt -- "${source_file}")

    if "${GPG_BIN}" "${decrypt_args[@]}" 3>"${status_file}" 2>/dev/null && \
       grep -q "^\[GNUPG:\] DECRYPTION_OKAY" "${status_file}" && \
       ! grep -q "^\[GNUPG:\] DECRYPTION_FAILED" "${status_file}"; then

        if grep -q "^\[GNUPG:\] GOODSIG" "${status_file}"; then
            WriteMessage "  [✓] Assinatura digital do remetente verificada com sucesso (GOODSIG)."
        fi

        chmod "${FILE_PERM}" -- "${tmp_out}" 2>/dev/null || true
        mv -f -- "${tmp_out}" "${target_out}"
        rm -f -- "${status_file}" 2>/dev/null || true
        WriteMessage "  [✓] Arquivo descriptografado com sucesso : ${target_out}"
        WriteMessage "=================================================="
        return 0
    else
        rm -f -- "${tmp_out}" "${status_file}" 2>/dev/null || true
        WriteMessage "  [✗] Falha ao descriptografar arquivo. Chave privada ausente, integridade violada ou payload inválido." >&2
        return 1
    fi
}

lookup_friendly_uid_by_keyid() {
    local keyid="$1"
    local name=""

    for flag in "--list-keys" "--list-secret-keys"; do
        name="$(LC_ALL=C "${GPG_BIN}" --batch --with-colons "${flag}" -- "${keyid}" 2>/dev/null | awk -F: '
            $1 == "uid" {
                uid = $10;
                sub(/[ \t]*<.*/, "", uid);
                sub(/[ \t]*\(.*/, "", uid);
                gsub(/^[ \t]+|[ \t]+$/, "", uid);
                if (uid != "") {
                    print uid;
                    exit;
                }
            }
        ')"
        if [[ -n "${name}" ]]; then
            printf '%s' "${name}"
            return 0
        fi
    done
    return 1
}

func_inspect_packets() {
    local raw_target="${1:-${FILE_IN}}"

    if [[ -z "${raw_target}" ]] && is_interactive_mode; then
        prompt_input "[?] Informe o caminho do arquivo para INSPEÇÃO FORENSE DE PACOTES: " raw_target
    fi

    if [[ -z "${raw_target}" ]]; then
        WriteMessage "  [✗] Erro: Arquivo para inspeção não informado." >&2
        return 1
    fi

    local target_file
    target_file="$(normalize_filepath "${raw_target}")"

    if [[ ! -f "${target_file}" || -L "${target_file}" ]]; then
        WriteMessage "  [✗] Erro: Arquivo para inspeção não encontrado ou é link simbólico: '${target_file}'" >&2
        return 1
    fi

    WriteMessage "=================================================="
    WriteMessage "[+] Inspeção Forense de Pacotes Criptográficos..."
    WriteMessage "[+] Arquivo analisado : ${target_file}"
    WriteMessage "[+] Motor GnuPG       : ${GPG_VER_FULL}"
    WriteMessage "--------------------------------------------------"

    local packet_count=0

    while IFS= read -r line; do
        if [[ "${line}" == *":pubkey enc packet:"* || "${line}" == *"pubkey enc packet"* ]]; then
            packet_count=$((packet_count + 1))
            local keyid
            keyid="$(echo "${line}" | grep -oE 'keyid [0-9A-Fa-f]+' | awk '{print $2}')"

            local key_name=""
            if [[ -n "${keyid}" ]]; then
                key_name="$(lookup_friendly_uid_by_keyid "${keyid}" || true)"
            fi

            if [[ -n "${key_name}" ]]; then
                WriteMessage "  [+] Pacote Criptográfico #${packet_count}: Chave = ${key_name} (KeyID: ${keyid:-desconhecido})"
            else
                WriteMessage "  [+] Pacote Criptográfico #${packet_count}: Destinatário KeyID = ${keyid:-desconhecido} (Nome não localizado no chaveiro)"
            fi
            WriteMessage "      Linha: ${line}"

            if [[ -n "${keyid}" ]]; then
                if "${GPG_BIN}" --batch --list-secret-keys -- "${keyid}" >/dev/null 2>&1; then
                    WriteMessage "      [✓] Chave Privada correspondente INSTALADA no servidor."
                else
                    WriteMessage "      [!] Chave Privada correspondente NÃO localizada no servidor."
                fi
            fi
        fi
    done < <(LC_ALL=C "${GPG_BIN}" --batch --list-packets -- "${target_file}" 2>&1 || true)

    if [[ "${packet_count}" -eq 0 ]]; then
        WriteMessage "  [!] Nenhum pacote assimétrico (pubkey enc) identificado no arquivo."
    fi
    WriteMessage "=================================================="
}

# ==============================================================================
# 8. MÓDULO 5: RENOVAÇÃO E ALTERAÇÃO DE EXPIRAÇÃO DE CHAVES
# ==============================================================================

func_change_key_expiration() {
    local target_query="${1:-${CLI_TARGET:-${EXPIRE_TARGET}}}"
    local new_expire="${2:-${PRAZO}}"

    acquire_keyring_lock

    local keys_list=()
    while IFS= read -r line; do
        [[ -n "${line}" ]] && keys_list+=("${line}")
    done < <(gpg_collect_primary_keys "secret" "false")

    if [[ ${#keys_list[@]} -eq 0 ]]; then
        WriteMessage "  [✗] Nenhuma chave privada encontrada no chaveiro para alteração de prazo." >&2
        return 1
    fi

    if [[ -z "${target_query}" ]]; then
        echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
        echo -e "${COLOR_BOLD}         CHAVES PRIVADAS DISPONÍVEIS PARA RENOVAÇÃO              ${COLOR_RESET}"
        echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
        local i=1
        for item in "${keys_list[@]}"; do
            local k_fpr="${item%%:*}"
            local k_uid="${item#*:}"
            printf "  [%2d] FPR: %b%s%b | UID: %b%s%b\n" "${i}" "${COLOR_CYAN}" "${k_fpr}" "${COLOR_RESET}" "${COLOR_GREEN}" "${k_uid}" "${COLOR_RESET}"
            i=$((i + 1))
        done
        echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
        prompt_input "[?] Digite o NÚMERO da chave, NOME/UID ou FPR (ou 0 para cancelar): " target_query

        if [[ -z "${target_query}" || "${target_query}" == "0" ]]; then
            WriteMessage "[!] Alteração de expiração cancelada pelo usuário."
            return 0
        fi
    fi

    local resolved_item
    resolved_item="$(resolve_key_from_list "${target_query}" "${keys_list[@]}" || true)"
    local selected_fpr="${resolved_item%%:*}"
    local selected_uid="${resolved_item#*:}"

    if [[ -z "${selected_fpr}" ]]; then
        WriteMessage "  [✗] Nenhuma chave privada encontrada para o alvo: '${target_query}'" >&2
        return 1
    fi

    if [[ -z "${new_expire}" ]] || { is_interactive_mode && [[ "${new_expire}" == "${DEFAULT_PRAZO}" ]]; }; then
        echo "  (Exemplos: 0 = sem expiração, 1w = 1 semana, 30d = 30 dias, 6m = 6 meses, 1y = 1 ano)"
        prompt_input "Informe o novo prazo de expiração a partir de hoje [${PRAZO}]: " input_exp
        new_expire="${input_exp:-${PRAZO}}"
    fi

    if is_interactive_mode; then
        echo -e "${COLOR_CYAN}------------------------------------------------------------------${COLOR_RESET}"
        echo -e "${COLOR_BOLD}[+] Confirmação de Alteração de Validade:${COLOR_RESET}"
        echo -e "    • Chave Alvo  : ${COLOR_GREEN}${selected_uid}${COLOR_RESET}"
        echo -e "    • Fingerprint : ${COLOR_CYAN}${selected_fpr}${COLOR_RESET}"
        echo -e "    • Novo Prazo  : ${COLOR_YELLOW}${new_expire}${COLOR_RESET}"
        echo -e "${COLOR_CYAN}------------------------------------------------------------------${COLOR_RESET}"
        if ! prompt_confirm "[?] Confirma a alteração da data de expiração desta chave? (s/N): " "N"; then
            WriteMessage "[!] Alteração de expiração cancelada pelo usuário."
            return 0
        fi
    fi

    WriteMessage "=================================================="
    WriteMessage "[+] Alterando prazo de validade da chave GPG..."
    WriteMessage "[+] Alvo selecionado      : ${selected_uid}"
    WriteMessage "[+] Fingerprint           : ${selected_fpr}"
    WriteMessage "[+] Novo prazo solicitado : ${new_expire}"
    WriteMessage "--------------------------------------------------"

    local expire_success=false

    if [[ "${GPG_ENGINE}" == "2.2" ]]; then
        if "${GPG_BIN}" --batch --yes --pinentry-mode loopback --quick-set-expire "${selected_fpr}" "${new_expire}" 2>/dev/null; then
            expire_success=true
            while read -r sub_fpr; do
                if [[ -n "${sub_fpr}" ]]; then
                    "${GPG_BIN}" --batch --yes --pinentry-mode loopback --quick-set-expire "${selected_fpr}" "${new_expire}" "${sub_fpr}" 2>/dev/null || true
                fi
            done < <("${GPG_BIN}" --batch --with-colons --list-keys "${selected_fpr}" 2>/dev/null | awk -F: '
                $1 == "sub" { is_sub = 1; next; }
                $1 == "fpr" && is_sub == 1 { print $10; is_sub = 0; }
                $1 != "fpr" && $1 != "sub" { is_sub = 0; }
            ')
            WriteMessage "  [✓] Expiração atualizada com sucesso no par de chaves (GPG 2.2/2.3+)."
        fi
    else
        local gpg_input
        gpg_input=$(printf 'expire\n%s\ny\nkey 1\nexpire\n%s\ny\nsave\n' "${new_expire}" "${new_expire}")

        if printf '%s\n' "${gpg_input}" | LC_ALL=C "${GPG_BIN}" --status-fd 2 --command-fd 0 --no-tty --edit-key "${selected_fpr}" >/dev/null 2>&1; then
            expire_success=true
            WriteMessage "  [✓] Expiração atualizada com sucesso (GPG 2.0)."
        fi
    fi

    if [[ "${expire_success}" != true ]]; then
        WriteMessage "  [✗] Falha ao atualizar expiração para FPR: ${selected_fpr}" >&2
        return 1
    fi

    local updated_epoch
    updated_epoch="$("${GPG_BIN}" --batch --with-colons --list-keys "${selected_fpr}" 2>/dev/null | awk -F: '$1 == "pub" {print $7}')"
    WriteMessage "  [+] Nova data de expiração gravada (Epoch: ${updated_epoch:-indefinido})"
    WriteMessage "=================================================="
}

# ==============================================================================
# 9. MÓDULO 6: DELEÇÃO DE CHAVES (INDIVIDUAL E EM MASSA)
# ==============================================================================

delete_single_fpr() {
    local target_fpr="$1"
    local target_label="${2:-Sem_UID}"
    local has_secret="$3"

    WriteMessage "--------------------------------------------------"
    WriteMessage "[*] Processando exclusão: ${target_label} (FPR: ${target_fpr})"

    if [[ "${GPG_ENGINE}" == "2.0" ]]; then
        if [[ "${has_secret}" == "true" ]]; then
            if "${GPG_BIN}" --batch --yes --delete-secret-and-public-key -- "${target_fpr}" 2>/dev/null; then
                WriteMessage "  [✓] Par (Secreta + Pública) removido com sucesso (GPG 2.0)."
                return 0
            else
                WriteMessage "  [✗] Falha ao remover par ${target_fpr}." >&2
                return 1
            fi
        else
            if "${GPG_BIN}" --batch --yes --delete-keys -- "${target_fpr}" 2>/dev/null; then
                WriteMessage "  [✓] Chave pública removida com sucesso (GPG 2.0)."
                return 0
            else
                WriteMessage "  [✗] Falha ao remover chave pública ${target_fpr}." >&2
                return 1
            fi
        fi
    else
        local sec_ok=true
        if [[ "${has_secret}" == "true" ]]; then
            if "${GPG_BIN}" --batch --yes --pinentry-mode loopback --delete-secret-keys -- "${target_fpr}" 2>/dev/null; then
                WriteMessage "  [✓] Chave privada removida com sucesso (GPG 2.2/2.3+)."
            elif "${GPG_BIN}" --batch --yes --pinentry-mode loopback --delete-secret-keys -- "${target_fpr}!" 2>/dev/null; then
                WriteMessage "  [✓] Chave privada removida com sucesso (fallback '!')."
            else
                WriteMessage "  [✗] Falha ao remover chave privada: ${target_fpr}" >&2
                sec_ok=false
            fi
        fi

        if "${GPG_BIN}" --batch --yes --delete-keys -- "${target_fpr}" 2>/dev/null; then
            WriteMessage "  [✓] Chave pública removida com sucesso (GPG 2.2/2.3+)."
            return 0
        else
            WriteMessage "  [✗] Falha ao remover chave pública: ${target_fpr}" >&2
            [[ "${sec_ok}" == "true" && "${has_secret}" == "true" ]] && return 0 || return 1
        fi
    fi
}

func_delete_all_keys() {
    acquire_keyring_lock

    WriteMessage "=================================================="
    WriteMessage "[!] ATENÇÃO: EXCLUSÃO EM MASSA DE TODAS AS CHAVES DO KEYRING!"
    WriteMessage "[+] Motor GnuPG detectado : ${GPG_VER_FULL} (Modo ${GPG_ENGINE}.x)"
    WriteMessage "[+] Log de execução       : ${LOGACNGST}"
    WriteMessage "--------------------------------------------------"

    "${GPG_BIN}" --list-keys --list-options show-uid-validity --keyid-format LONG 2>/dev/null || true

    WriteMessage "--------------------------------------------------"
    if [[ "${FORCE_YES}" != true ]]; then
        printf '%bDigite '\''DELETAR'\'' em maiúsculas para confirmar a exclusão em massa: %b' "${COLOR_RED}${COLOR_BOLD}" "${COLOR_RESET}"
        read -r confirmacao
        confirmacao="${confirmacao%$'\r'}"
        if [[ "${confirmacao}" != "DELETAR" ]]; then
            WriteMessage "[!] Operação de exclusão em massa cancelada pelo usuário."
            return 0
        fi
    fi

    local removed_sec_count=0
    local removed_pub_count=0

    WriteMessage "[+] 1/2. Coletando e removendo pares com CHAVES PRIVADAS (secret-keys)..."
    while IFS=":" read -r fpr key_name; do
        [[ -z "${fpr}" ]] && continue
        if delete_single_fpr "${fpr}" "${key_name}" "true"; then
            removed_sec_count=$((removed_sec_count + 1))
        fi
    done < <(gpg_collect_primary_keys "secret" "true")

    WriteMessage "--------------------------------------------------"
    WriteMessage "[+] 2/2. Coletando e removendo CHAVES PÚBLICAS restantes (public-keys)..."
    while IFS=":" read -r fpr key_name; do
        [[ -z "${fpr}" ]] && continue
        if delete_single_fpr "${fpr}" "${key_name}" "false"; then
            removed_pub_count=$((removed_pub_count + 1))
        fi
    done < <(gpg_collect_primary_keys "public" "true")

    WriteMessage "=================================================="
    WriteMessage "[+] Processo de limpeza em massa concluído!"
    WriteMessage "[+] Total de pares privados processados : ${removed_sec_count}"
    WriteMessage "[+] Total de públicas avulsas removidas : ${removed_pub_count}"
    WriteMessage "=================================================="
}

func_delete_single_key() {
    local target_query="${1:-${CLI_TARGET:-${DELETE_TARGET}}}"

    acquire_keyring_lock

    local keys_list=()
    while IFS= read -r line; do
        [[ -n "${line}" ]] && keys_list+=("${line}")
    done < <(gpg_collect_primary_keys "public" "false")

    if [[ ${#keys_list[@]} -eq 0 ]]; then
        WriteMessage "[!] Nenhuma chave encontrada no chaveiro atual."
        return 0
    fi

    if [[ -z "${target_query}" ]]; then
        echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
        echo -e "${COLOR_BOLD}                 CHAVES DISPONÍVEIS NO KEYRING                    ${COLOR_RESET}"
        echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
        local i=1
        for item in "${keys_list[@]}"; do
            local k_fpr="${item%%:*}"
            local k_uid="${item#*:}"
            printf "  [%2d] FPR: %b%s%b | UID: %b%s%b\n" "${i}" "${COLOR_CYAN}" "${k_fpr}" "${COLOR_RESET}" "${COLOR_GREEN}" "${k_uid}" "${COLOR_RESET}"
            i=$((i + 1))
        done
        echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
        prompt_input "[?] Digite o NÚMERO da chave, parte do NOME/UID ou a FPR (ou 0 para cancelar): " target_query

        if [[ -z "${target_query}" || "${target_query}" == "0" ]]; then
            WriteMessage "[!] Deleção individual cancelada pelo usuário."
            return 0
        fi
    fi

    local resolved_item
    resolved_item="$(resolve_key_from_list "${target_query}" "${keys_list[@]}" || true)"
    local selected_fpr="${resolved_item%%:*}"
    local selected_uid="${resolved_item#*:}"

    if [[ -z "${selected_fpr}" ]]; then
        WriteMessage "  [✗] Nenhuma chave encontrada correspondente a: '${target_query}'" >&2
        return 1
    fi

    local has_sec="false"
    if "${GPG_BIN}" --batch --with-colons --list-secret-keys -- "${selected_fpr}" >/dev/null 2>&1; then
        has_sec="true"
    fi

    if [[ "${FORCE_YES}" != true ]]; then
        echo ""
        echo -e "${COLOR_YELLOW}[!] Chave selecionada : ${COLOR_GREEN}${selected_uid}${COLOR_RESET}"
        echo -e "${COLOR_YELLOW}[!] Fingerprint       : ${COLOR_CYAN}${selected_fpr}${COLOR_RESET}"
        echo -e "${COLOR_YELLOW}[!] Possui Privada?   : ${COLOR_MAGENTA}${has_sec}${COLOR_RESET}"
        if ! prompt_confirm "[?] Confirma a exclusão desta chave? (s/N): " "N"; then
            WriteMessage "[!] Exclusão individual cancelada pelo usuário."
            return 0
        fi
    fi

    delete_single_fpr "${selected_fpr}" "${selected_uid}" "${has_sec}"
}

# ==============================================================================
# 10. MÓDULO 7: MENUS INTERATIVOS (TUI COM CORES ANSI)
# ==============================================================================

menu_configure_variables() {
    while true; do
        clear
        echo -e "${COLOR_BLUE}======================================================================"${COLOR_RESET}
        echo -e "${COLOR_BOLD}               CONFIGURAÇÃO DE VARIÁVEIS E PARÂMETROS                 ${COLOR_RESET}"
        echo -e "${COLOR_BLUE}======================================================================"${COLOR_RESET}
        echo -e "  [1] E-mail padrão (Geração)       : ${COLOR_GREEN}${EMAIL}${COLOR_RESET}"
        echo -e "  [2] Arquivo de lista (Geração)    : ${COLOR_GREEN}${LISTA}${COLOR_RESET}"
        echo -e "  [3] Período de expiração (Prazo)  : ${COLOR_GREEN}${PRAZO}${COLOR_RESET}"
        echo -e "  [4] Algoritmo e Tamanho de Chave  : ${COLOR_GREEN}${KEY_TYPE^^} (${KEY_LENGTH} bits)${COLOR_RESET}"
        echo -e "  [5] Diretório de Exportação       : ${COLOR_GREEN}${EXPORT_DIR}${COLOR_RESET}"
        echo -e "  [6] Diretório de Importação       : ${COLOR_GREEN}${IMPORT_DIR}${COLOR_RESET}"
        echo -e "  [7] Permissão Arq. Públicos/Enc   : ${COLOR_GREEN}${FILE_PERM}${COLOR_RESET}"
        echo -e "  [8] Permissão Arq. Privados (.asc): ${COLOR_GREEN}${PRIV_FILE_PERM}${COLOR_RESET}"
        echo -e "  [9] Permissão do Diretório Export : ${COLOR_GREEN}${DIR_PERM}${COLOR_RESET}"
        echo -e " [10] Caminho do Arquivo de Log     : ${COLOR_GREEN}${LOGACNGST}${COLOR_RESET}"
        echo -e "  [D] ${COLOR_YELLOW}Restaurar todos os valores padrão (Default)${COLOR_RESET}"
        echo -e "  [0] Voltar ao Menu Principal"
        echo -e "${COLOR_BLUE}======================================================================"${COLOR_RESET}
        prompt_input "Escolha qual variável deseja alterar: " var_opt

        case "${var_opt}" in
            1)
                prompt_input "Novo E-mail padrão [${EMAIL}]: " input_val
                EMAIL="${input_val:-${EMAIL}}"
                ;;
            2)
                prompt_input "Novo Arquivo de lista [${LISTA}]: " input_val
                LISTA="${input_val:-${LISTA}}"
                ;;
            3)
                echo "  (Exemplos: 0 = sem expiração, 1w = 1 semana, 30d = 30 dias, 6m = 6 meses, 1y = 1 ano)"
                prompt_input "Novo Período de expiração [${PRAZO}]: " input_val
                PRAZO="${input_val:-${PRAZO}}"
                ;;
            4)
                echo "  Selecione o perfil de algoritmo:"
                echo "   1) RSA 2048 bits (Padrão corporativo compatível v2.0/v2.2+)"
                echo "   2) RSA 3072 bits (Segurança estendida)"
                echo "   3) RSA 4096 bits (Alta segurança legada)"
                echo "   4) Ed25519 / Cv25519 (Curvas modernas - Requer GPG 2.1+)"
                prompt_input "Opção [1-4]: " alg_opt
                case "${alg_opt}" in
                    1) KEY_TYPE="RSA"; KEY_LENGTH="2048" ;;
                    2) KEY_TYPE="RSA"; KEY_LENGTH="3072" ;;
                    3) KEY_TYPE="RSA"; KEY_LENGTH="4096" ;;
                    4) KEY_TYPE="ED25519"; KEY_LENGTH="256" ;;
                    *) echo -e "  ${COLOR_RED}[✗] Opção inválida!${COLOR_RESET}"; sleep 1 ;;
                esac
                ;;
            5)
                prompt_input "Novo Diretório de Exportação [${EXPORT_DIR}]: " input_val
                EXPORT_DIR="${input_val:-${EXPORT_DIR}}"
                ;;
            6)
                prompt_input "Novo Diretório de Importação [${IMPORT_DIR}]: " input_val
                IMPORT_DIR="${input_val:-${IMPORT_DIR}}"
                ;;
            7)
                prompt_input "Nova Permissão Arquivos Públicos (octal, ex: 644) [${FILE_PERM}]: " input_val
                if [[ -n "${input_val}" ]]; then
                    if is_valid_octal_perm "${input_val}"; then
                        FILE_PERM="${input_val}"
                    else
                        echo -e "  ${COLOR_RED}[✗] Permissão octal inválida! Use 3 ou 4 dígitos (ex: 644).${COLOR_RESET}"
                        sleep 1.5
                    fi
                fi
                ;;
            8)
                prompt_input "Nova Permissão Arquivos Privados (octal, ex: 600) [${PRIV_FILE_PERM}]: " input_val
                if [[ -n "${input_val}" ]]; then
                    if is_valid_octal_perm "${input_val}"; then
                        PRIV_FILE_PERM="${input_val}"
                    else
                        echo -e "  ${COLOR_RED}[✗] Permissão octal inválida! Use 3 ou 4 dígitos (ex: 600, 400).${COLOR_RESET}"
                        sleep 1.5
                    fi
                fi
                ;;
            9)
                prompt_input "Nova Permissão de Diretório (octal, ex: 755) [${DIR_PERM}]: " input_val
                if [[ -n "${input_val}" ]]; then
                    if is_valid_octal_perm "${input_val}"; then
                        DIR_PERM="${input_val}"
                    else
                        echo -e "  ${COLOR_RED}[✗] Permissão octal inválida! Use 3 ou 4 dígitos (ex: 755, 700).${COLOR_RESET}"
                        sleep 1.5
                    fi
                fi
                ;;
            10)
                prompt_input "Novo Caminho de Log [${LOGACNGST}]: " input_val
                if [[ -n "${input_val}" ]]; then
                    LOGACNGST="${input_val}"
                    init_logging
                fi
                ;;
            [dD])
                EMAIL="${DEFAULT_EMAIL}"
                LISTA="${DEFAULT_LISTA}"
                PRAZO="${DEFAULT_PRAZO}"
                KEY_TYPE="${DEFAULT_KEY_TYPE}"
                KEY_LENGTH="${DEFAULT_KEY_LENGTH}"
                EXPORT_DIR="${DEFAULT_EXPORT_DIR}"
                IMPORT_DIR="${DEFAULT_IMPORT_DIR}"
                DIR_PERM="${DEFAULT_DIR_PERM}"
                FILE_PERM="${DEFAULT_FILE_PERM}"
                PRIV_FILE_PERM="${DEFAULT_PRIV_FILE_PERM}"
                LOGACNGST="${DEFAULT_LOG}"
                init_logging
                WriteMessage "[+] Variáveis restauradas para os valores padrão."
                sleep 1
                ;;
            0)
                break
                ;;
            *)
                echo -e "  ${COLOR_RED}[✗] Opção inválida!${COLOR_RESET}"
                sleep 1
                ;;
        esac
    done
}

menu_delete_options() {
    while true; do
        clear
        echo -e "${COLOR_BLUE}======================================================================"${COLOR_RESET}
        echo -e "${COLOR_BOLD}                     OPÇÕES DE DELEÇÃO DE CHAVES                      ${COLOR_RESET}"
        echo -e "${COLOR_BLUE}======================================================================"${COLOR_RESET}
        echo -e "  Motor GnuPG ativo : ${COLOR_CYAN}${GPG_VER_FULL} (Modo compatível ${GPG_ENGINE}.x)${COLOR_RESET}"
        echo -e "${COLOR_CYAN}----------------------------------------------------------------------${COLOR_RESET}"
        echo -e "  [1] Deleção INDIVIDUAL (Selecionar chave específica da lista/UID/FPR)"
        echo -e "  [2] ${COLOR_RED}Deleção EM MASSA (Apagar TODAS as chaves públicas e privadas)${COLOR_RESET}"
        echo -e "  [3] Listar chaves atuais do chaveiro"
        echo -e "  [0] Voltar ao Menu Principal"
        echo -e "${COLOR_BLUE}======================================================================"${COLOR_RESET}
        prompt_input "Escolha uma opção [0-3]: " del_opt

        case "${del_opt}" in
            1)
                func_delete_single_key ""
                pause_menu
                ;;
            2)
                func_delete_all_keys
                pause_menu
                ;;
            3)
                echo -e "${COLOR_CYAN}----------------------------------------------------------------------${COLOR_RESET}"
                "${GPG_BIN}" --list-keys --list-options show-uid-validity --keyid-format LONG 2>/dev/null || true
                echo -e "${COLOR_CYAN}----------------------------------------------------------------------${COLOR_RESET}"
                pause_menu
                ;;
            0)
                break
                ;;
            *)
                echo -e "  ${COLOR_RED}[✗] Opção inválida!${COLOR_RESET}"
                sleep 1
                ;;
        esac
    done
}

show_main_menu() {
    INTERACTIVE_SESSION=true

    while true; do
        clear
        local total_pub_keys
        local total_sec_keys
        total_pub_keys="$("${GPG_BIN}" --batch --with-colons --list-keys 2>/dev/null | awk -F: '$1 == "pub" {c++} END {print c+0}')"
        total_sec_keys="$("${GPG_BIN}" --batch --with-colons --list-secret-keys 2>/dev/null | awk -F: '$1 == "sec" {c++} END {print c+0}')"

        echo -e "${COLOR_BLUE}======================================================================"${COLOR_RESET}
        echo -e "${COLOR_BOLD}${COLOR_GREEN}   GERENCIAMENTO DE CHAVES GPG BY MARCELO SOARES        ${COLOR_RESET}"
        echo -e "${COLOR_BLUE}======================================================================"${COLOR_RESET}
        echo -e "  Ambiente Detectado : ${COLOR_CYAN}GnuPG ${GPG_VER_FULL} (Engine Automática: v${GPG_ENGINE}.x)${COLOR_RESET}"
        echo -e "  Status do Keyring  : ${COLOR_YELLOW}${total_pub_keys} Pública(s)${COLOR_RESET} | ${COLOR_MAGENTA}${total_sec_keys} Privada(s)${COLOR_RESET}"
        echo -e "${COLOR_BLUE}----------------------------------------------------------------------${COLOR_RESET}"
        echo -e "  ${COLOR_BOLD}PARÂMETROS ATUAIS:${COLOR_RESET}"
        echo -e "   • E-mail padrão   : ${COLOR_WHITE}${EMAIL}${COLOR_RESET}"
        echo -e "   • Algoritmo/Tam   : ${COLOR_WHITE}${KEY_TYPE^^} (${KEY_LENGTH} bits)${COLOR_RESET}"
        echo -e "   • Lista (Geração) : ${COLOR_WHITE}${LISTA}${COLOR_RESET}   | Expiração : ${COLOR_WHITE}${PRAZO}${COLOR_RESET}"
        echo -e "   • Dir. Exportação : ${COLOR_WHITE}${EXPORT_DIR}/${COLOR_RESET} (Dir:${DIR_PERM} | Pub:${FILE_PERM} | Priv:${PRIV_FILE_PERM})"
        echo -e "   • Dir. Importação : ${COLOR_WHITE}${IMPORT_DIR}/${COLOR_RESET}"
        echo -e "   • Arquivo de Log  : ${COLOR_WHITE}${LOGACNGST}${COLOR_RESET}"
        echo -e "${COLOR_BLUE}======================================================================"${COLOR_RESET}
        echo -e "  ${COLOR_BOLD}OPERAÇÕES DE CICLO DE VIDA DE CHAVES:${COLOR_RESET}"
        echo -e "   [1] CRIAR Chaves em Massa (a partir de '${LISTA}')"
        echo -e "   [2] EXPORTAR Chaves Públicas (.txt) e Privadas (.asc)"
        echo -e "   [3] IMPORTAR Chaves e Aplicar Ultimate Trust (Chaves Próprias)"
        echo -e "   [4] ALTERAR Expiração / Validade de Par de Chaves"
        echo -e "   [5] DELETAR Chaves (Individual ou Limpeza em Massa)"
        echo -e "${COLOR_BLUE}----------------------------------------------------------------------${COLOR_RESET}"
        echo -e "  ${COLOR_BOLD}OPERAÇÕES CRIPTOGRÁFICAS DE ARQUIVOS:${COLOR_RESET}"
        echo -e "   [6] CRIPTOGRAFAR Arquivo (Selecionar Destinatário/Chave Pública)"
        echo -e "   [7] DESCRIPTOGRAFAR Arquivo (.gpg / .asc)"
        echo -e "   [8] INSPECIONAR Pacotes Criptográficos de Arquivo"
        echo -e "${COLOR_BLUE}----------------------------------------------------------------------${COLOR_RESET}"
        echo -e "  ${COLOR_BOLD}CONFIGURAÇÃO E AUDITORIA:${COLOR_RESET}"
        echo -e "   [L] LISTAR Chaves e Níveis de Confiança no Keyring Atual"
        echo -e "   [C] CONFIGURAR Variáveis / Parâmetros da Sessão"
        echo -e "   [H] EXIBIR GUIA DE AJUDA E EXEMPLOS PRÁTICOS"
        echo -e "   [0] Sair"
        echo -e "${COLOR_BLUE}======================================================================"${COLOR_RESET}
        prompt_input "Selecione a opção desejada: " main_opt

        case "${main_opt}" in
            1)
                func_generate_keys || true
                pause_menu
                ;;
            2)
                func_export_keys || true
                pause_menu
                ;;
            3)
                func_import_keys || true
                pause_menu
                ;;
            4)
                func_change_key_expiration "" "" || true
                pause_menu
                ;;
            5)
                menu_delete_options
                ;;
            6)
                echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
                func_encrypt_file "" "" "" || true
                pause_menu
                ;;
            7)
                echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
                func_decrypt_file "" "" || true
                pause_menu
                ;;
            8)
                echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
                func_inspect_packets "" || true
                pause_menu
                ;;
            [lL])
                echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
                echo -e "${COLOR_BOLD}[+] CHAVES PÚBLICAS E NÍVEL DE CONFIANÇA (TRUST):${COLOR_RESET}"
                "${GPG_BIN}" --list-keys --list-options show-uid-validity --keyid-format LONG 2>/dev/null || true
                echo -e "${COLOR_BLUE}------------------------------------------------------------------${COLOR_RESET}"
                echo -e "${COLOR_BOLD}[+] CHAVES PRIVADAS (SECRET KEYS):${COLOR_RESET}"
                "${GPG_BIN}" --list-secret-keys --keyid-format LONG 2>/dev/null || true
                echo -e "${COLOR_BLUE}==================================================================${COLOR_RESET}"
                pause_menu
                ;;
            [cC])
                menu_configure_variables
                ;;
            [hH])
                usage_extended_help
                pause_menu
                ;;
            0)
                WriteMessage "[+] Encerrando gpgManager.sh."
                exit 0
                ;;
            *)
                echo -e "  ${COLOR_RED}[✗] Opção inválida!${COLOR_RESET}"
                sleep 1
                ;;
        esac
    done
}

# ==========================================================================
# 11. PARSER DE ARGUMENTOS VIA LINHA DE COMANDO, AJUDA E EXEMPLOS PRÁTICOS
# ==========================================================================

usage_extended_help() {
    printf '\n'
    printf '%b=================================================================%b\n' "${COLOR_BOLD}${COLOR_GREEN}" "${COLOR_RESET}"
    printf '%b          GUIA DE AJUDA, REFERÊNCIA E EXEMPLOS PRÁTICOS          %b\n' "${COLOR_BOLD}${COLOR_GREEN}" "${COLOR_RESET}"
    printf '%b=================================================================%b\n' "${COLOR_BOLD}${COLOR_GREEN}" "${COLOR_RESET}"
    printf '\n'
    printf '%b1. SOBRE O ORQUESTRADOR:%b\n' "${COLOR_BOLD}" "${COLOR_RESET}"
    printf '   O gpgManager.sh é a suíte unificada para gestão de chaves OpenPGP e automação\n'
    printf '   de criptografia em ambientes corporativos de transferência gerenciada de arquivos.\n'
    printf '   Suporta nativamente os motores GnuPG 2.0.x (Oracle Linux 7)\n'
    printf '   e GnuPG 2.2.x+ (Oracle Linux 8/9, RHEL e Debian), aplicando hardening estrito\n'
    printf '   de permissões (umask 077, chaves privadas 600, públicas 644) e proteção contra\n'
    printf '   ataques de injeção e links simbólicos.\n'
    printf '\n'
    printf '%b2. EXEMPLOS DE USO VIA CLI (AUTOMAÇÃO E CRON / FILE TRANSFER SERVER):%b\n' "${COLOR_BOLD}" "${COLOR_RESET}"
    printf '\n'
    printf '   %ba) Geração em massa de chaves a partir de lista de nomes:%b\n' "${COLOR_CYAN}" "${COLOR_RESET}"
    printf '      %s --action generate --list nomes.txt --email suporte@empresa.com.br --expire 1y\n' "$0"
    printf '\n'
    printf '   %bb) Exportação de chaves públicas (.txt) e privadas (.asc) com permissões seguras:%b\n' "${COLOR_CYAN}" "${COLOR_RESET}"
    printf '      %s --action export --export-dir /var/servu/chaves_exportar --file-perm 644 --priv-file-perm 600\n' "$0"
    printf '\n'
    printf '   %bc) Importação em massa de chaves e aplicação de Ultimate Trust nas chaves próprias:%b\n' "${COLOR_CYAN}" "${COLOR_RESET}"
    printf '      %s --action import --import-dir /var/servu/chaves_importar\n' "$0"
    printf '\n'
    printf '   %bd) Criptografia automatizada de remessa para parceiro externo:%b\n' "${COLOR_CYAN}" "${COLOR_RESET}"
    printf '      %s --action encrypt --file-in remessa_banco.csv --recipient PARCEIRO_EXTERNO --file-out remessa_banco.csv.gpg\n' "$0"
    printf '\n'
    printf '   %be) Descriptografia de arquivo recebido com verificação de integridade:%b\n' "${COLOR_CYAN}" "${COLOR_RESET}"
    printf '      %s --action decrypt --file-in arquivo_recebido.gpg --file-out dados_processados.csv\n' "$0"
    printf '\n'
    printf '   %bf) Inspeção forense de pacotes criptográficos em arquivo recebido (Anti-Spoofing):%b\n' "${COLOR_CYAN}" "${COLOR_RESET}"
    printf '      %s --action inspect --file-in arquivo_recebido.gpg\n' "$0"
    printf '\n'
    printf '   %bg) Renovação / alteração de prazo de expiração de chave:%b\n' "${COLOR_CYAN}" "${COLOR_RESET}"
    printf '      %s --action expire --target NOME_OU_FPR --expire 2y\n' "$0"
    printf '\n'
    printf '   %bh) Limpeza total automatizada do keyring (Modo forçado):%b\n' "${COLOR_CYAN}" "${COLOR_RESET}"
    printf '      %s --action delete-all --yes\n' "$0"
    printf '\n'
    printf '%b3. CONVENÇÕES DE ARQUIVOS:%b\n' "${COLOR_BOLD}" "${COLOR_RESET}"
    printf '   • Extensão %b.txt%b : Utilizada para chaves PÚBLICAS (Permissão recomendada: 644).\n' "${COLOR_GREEN}" "${COLOR_RESET}"
    printf '   • Extensão %b.asc%b : Utilizada para chaves PRIVADAS (Permissão estrita: 600).\n' "${COLOR_GREEN}" "${COLOR_RESET}"
    printf '   • Extensão %b.gpg%b : Utilizada para arquivos cifrados em trânsito.\n' "${COLOR_GREEN}" "${COLOR_RESET}"
    printf '\n'
    printf '%b4. VARIÁVEIS DE AMBIENTE SUPORTADAS:%b\n' "${COLOR_BOLD}" "${COLOR_RESET}"
    printf '   • GNUPGHOME    : Define o diretório base do chaveiro GPG (essencial para sandboxing).\n'
    printf '   • LOGACNGST    : Define o caminho personalizado do arquivo de auditoria e log.\n'
    printf '   • NO_COLOR     : Desativa códigos de cor ANSI na saída (padrão no-color.org).\n'
    printf '%b======================================================================%b\n' "${COLOR_BOLD}${COLOR_GREEN}" "${COLOR_RESET}"
}

usage_cli() {
    cat <<EOF
Uso: $0 [OPÇÕES]

Se executado sem parâmetros, abre o MENU INTERATIVO (TUI) com suporte a cores e assistentes visuais.
Se executado com uma ação (--action), opera em modo autônomo (CLI).

Ações (--action, -a):
  generate               Gera pares de chaves em lote a partir do arquivo de lista
  export                 Exporta chaves públicas (.txt) e privadas (.asc)
  import                 Importa chaves (.txt/.asc) e aplica Ultimate Trust às chaves próprias
  encrypt                Criptografa um arquivo (-f obrigatório, -r opcional)
  decrypt                Descriptografa um arquivo (-f obrigatório)
  inspect                Inspeciona os pacotes criptográficos do arquivo (-f)
  expire                 Altera prazo de validade de um par (--target e -p)
  delete-all             Remove TODAS as chaves do chaveiro (-y para forçar)
  delete-one             Remove chave específica (--target <FPR|UID>)
  list                   Lista chaves públicas e secretas com níveis de confiança

Parâmetros de Criptografia & Arquivos:
  -f, --file-in <ARQ>        Arquivo de entrada para encrypt, decrypt ou inspect
  -O, --file-out <ARQ>       Arquivo de saída para encrypt ou decrypt
  -r, --recipient <DEST>     Destinatário (UID/FPR) para encrypt

Parâmetros Gerais (sobrescrevem padrões):
  --target <FPR|UID>         Alvo para delete-one ou expire
  -p, --expire <PRAZO>       Prazo de expiração (Padrão: ${PRAZO})
  --key-type <TIPO>          Tipo de chave: RSA ou ED25519 (Padrão: ${KEY_TYPE})
  --key-length <BITS>        Tamanho da chave RSA: 2048, 3072, 4096 (Padrão: ${KEY_LENGTH})
  -e, --email <EMAIL>        E-mail padrão para geração (Padrão: ${EMAIL})
  -l, --list <ARQUIVO>       Arquivo de lista para geração (Padrão: ${LISTA})
  -o, --export-dir <DIR>     Diretório de exportação (Padrão: ${EXPORT_DIR})
  -i, --import-dir <DIR>     Diretório de importação (Padrão: ${IMPORT_DIR})
  --file-perm <MODO>         Permissão octal de arquivos públicos/cifrados (Padrão: ${FILE_PERM})
  --priv-file-perm <MODO>    Permissão octal de chaves privadas .asc (Padrão: ${PRIV_FILE_PERM})
  --dir-perm <MODO>          Permissão octal do diretório (Padrão: ${DIR_PERM})
  --log <ARQUIVO_LOG>        Caminho do arquivo de log (Padrão: ${LOGACNGST})
  -y, --yes                  Confirma operações sem perguntar
  -h, --help                 Exibe esta ajuda resumida e exemplos
  --help-ext                 Exibe o guia de referência completo e exemplos de USO
EOF
}

require_arg() {
    if [[ $# -lt 2 || -z "$2" ]]; then
        printf '%b[ERROR] A opção '\''%s'\'' exige um argumento válido.%b\n' "${COLOR_RED}" "$1" "${COLOR_RESET}" >&2
        exit 1
    fi
}

require_non_flag_arg() {
    if [[ $# -lt 2 || -z "$2" || "$2" == -* ]]; then
        printf '%b[ERROR] A opção '\''%s'\'' exige um argumento válido.%b\n' "${COLOR_RED}" "$1" "${COLOR_RESET}" >&2
        exit 1
    fi
}

parse_cli_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -a|--action)
                require_non_flag_arg "$@"
                CLI_ACTION="$2"
                shift 2
                ;;
            -f|--file-in)
                require_arg "$@"
                FILE_IN="$2"
                shift 2
                ;;
            -O|--file-out)
                require_arg "$@"
                FILE_OUT="$2"
                shift 2
                ;;
            -r|--recipient)
                require_non_flag_arg "$@"
                RECIPIENT="$2"
                shift 2
                ;;
            --target)
                require_non_flag_arg "$@"
                CLI_TARGET="$2"
                DELETE_TARGET="$2"
                EXPIRE_TARGET="$2"
                shift 2
                ;;
            -e|--email)
                require_non_flag_arg "$@"
                EMAIL="$2"
                shift 2
                ;;
            -l|--list)
                require_non_flag_arg "$@"
                LISTA="$2"
                shift 2
                ;;
            -p|--expire)
                require_non_flag_arg "$@"
                PRAZO="$2"
                shift 2
                ;;
            --key-type)
                require_non_flag_arg "$@"
                KEY_TYPE="${2^^}"
                shift 2
                ;;
            --key-length)
                require_non_flag_arg "$@"
                KEY_LENGTH="$2"
                shift 2
                ;;
            -o|--export-dir)
                require_non_flag_arg "$@"
                EXPORT_DIR="$2"
                shift 2
                ;;
            -i|--import-dir)
                require_non_flag_arg "$@"
                IMPORT_DIR="$2"
                shift 2
                ;;
            --file-perm)
                require_non_flag_arg "$@"
                is_valid_octal_perm "$2" || { printf '%b[ERROR] Permissão octal inválida: %s%b\n' "${COLOR_RED}" "$2" "${COLOR_RESET}" >&2; exit 1; }
                FILE_PERM="$2"
                shift 2
                ;;
            --priv-file-perm)
                require_non_flag_arg "$@"
                is_valid_octal_perm "$2" || { printf '%b[ERROR] Permissão octal inválida: %s%b\n' "${COLOR_RED}" "$2" "${COLOR_RESET}" >&2; exit 1; }
                PRIV_FILE_PERM="$2"
                shift 2
                ;;
            --dir-perm)
                require_non_flag_arg "$@"
                is_valid_octal_perm "$2" || { printf '%b[ERROR] Permissão octal inválida: %s%b\n' "${COLOR_RED}" "$2" "${COLOR_RESET}" >&2; exit 1; }
                DIR_PERM="$2"
                shift 2
                ;;
            --log)
                require_non_flag_arg "$@"
                LOGACNGST="$2"
                shift 2
                ;;
            -y|--yes)
                FORCE_YES=true
                shift 1
                ;;
            -h|--help)
                usage_cli
                exit 0
                ;;
            --help-ext)
                usage_extended_help
                exit 0
                ;;
            *)
                printf '%b[ERROR] Parâmetro desconhecido: '\''%s'\''. Use --help para consultar as opções.%b\n' "${COLOR_RED}" "$1" "${COLOR_RESET}" >&2
                exit 1
                ;;
        esac
    done
}

# ==============================================================================
# 12. PONTO DE ENTRADA PRINCIPAL (MAIN)
# ==============================================================================

main() {
    if [[ $# -gt 0 ]]; then
        parse_cli_args "$@"
    fi

    init_logging
    detect_gpg_version

    if [[ -z "${CLI_ACTION}" ]]; then
        show_main_menu
        exit 0
    fi

    case "${CLI_ACTION}" in
        generate)
            func_generate_keys
            ;;
        export)
            func_export_keys
            ;;
        import)
            func_import_keys
            ;;
        encrypt)
            func_encrypt_file "${FILE_IN}" "${FILE_OUT}" "${RECIPIENT}"
            ;;
        decrypt)
            func_decrypt_file "${FILE_IN}" "${FILE_OUT}"
            ;;
        inspect)
            func_inspect_packets "${FILE_IN}"
            ;;
        expire)
            func_change_key_expiration "${CLI_TARGET:-${EXPIRE_TARGET}}" "${PRAZO}"
            ;;
        delete-all)
            func_delete_all_keys
            ;;
        delete-one)
            if [[ -z "${CLI_TARGET:-${DELETE_TARGET}}" ]]; then
                abort "Para '--action delete-one', informe o alvo com '--target <FPR_OU_UID>'"
            fi
            func_delete_single_key "${CLI_TARGET:-${DELETE_TARGET}}"
            ;;
        list)
            "${GPG_BIN}" --list-keys --list-options show-uid-validity --keyid-format LONG 2>/dev/null || true
            "${GPG_BIN}" --list-secret-keys --keyid-format LONG 2>/dev/null || true
            ;;
        *)
            abort "Ação inválida '${CLI_ACTION}'. Use --help para ver as opções disponíveis."
            ;;
    esac
}

main "$@"
