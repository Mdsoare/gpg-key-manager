# 🔐 GPG Key Manager Suite

[![DevSecOps Unified Security Scan](https://github.com/Mdsoare/gpg-key-manager/actions/workflows/security-scan.yml/badge.svg)](https://github.com/Mdsoare/gpg-key-manager/actions/workflows/security-scan.yml)
![Shell Script](https://img.shields.io/badge/shell-bash-blue.svg)
![GnuPG](https://img.shields.io/badge/GnuPG-v2.x-0093DD?logo=gnu&logoColor=white)
![dos2unix](https://img.shields.io/badge/utility-dos2unix-orange.svg)
![License MIT](https://img.shields.io/badge/license-MIT-green.svg)
![Compliance](https://img.shields.io/badge/compliance-LGPD%20%7C%20GDPR-purple.svg)

---

🔑 Suite Corporativa de Gestão de Ciclo de Vida, Operações Criptográficas e DevSecOps

A **GPG Key Manager Suite** é uma solução de nível de produção desenvolvida em Bash para orquestrar o ciclo de vida completo de chaves assimétricas OpenPGP, executar operações criptográficas de arquivos em lote (com foco em fluxos de transferência de arquivos) e garantir conformidade de segurança, privacidade e auditoria em ambientes Linux corporativos (**Oracle Linux, RHEL, CentOS, AlmaLinux, Rocky Linux e Debian**).

A suíte opera nativamente tanto em ambientes legados dotados de **GnuPG 2.0.x** quanto em distribuições modernas com **GnuPG 2.2.x, 2.3.x e 2.4.x+**, realizando auto-roteamento dinâmico de parâmetros de linha de comando, compatibilidade de pinentry, hardening estrito de permissões (`umask 077`), escrita atômica anti-TOCTOU, bloqueio de *Symlink Attacks* e *Option Injection*, e tratamento arquitetural de chaveiros legados (`secring.gpg`/`pubring.gpg`) e modernos (`pubring.kbx`).

---

## 🛠️ Tecnologias Utilizadas

* **Bash Shell Scripting**
* **GnuPG (gpg)**
* **Linux CLI Tools** (`sed`, `tr`, `awk`, `grep`, `flock`, `dos2unix`, etc.)

---

## 📌 Índice

1. [Componentes da Suite](#-componentes-da-suite)
2. [Matriz de Compatibilidade de Motores GnuPG](#-matriz-de-compatibilidade-de-motores-gnupg)
3. [Estrutura do Pacote e Arquitetura de Diretórios](#-estrutura-do-pacote-e-arquitetura-de-diretórios)
4. [Instalação e Pré-requisitos](#-instalação-e-pré-requisitos)
5. [Guia de Operação do `gpgManager.sh`](#-guia-de-operação-do-gpgmanagersh)
   * [Modo 1: Interface Interativa de Terminal (TUI)](#modo-1-interface-interativa-de-terminal-tui)
   * [Modo 2: Modo Autônomo e Automação (CLI)](#modo-2-modo-autônomo-e-automação-cli)
   * [Matriz Completa de Flags e Parâmetros](#matriz-completa-de-flags-e-parâmetros)
6. [Módulos Funcionais, Segurança File Transfer Server e Regras de Negócio](#-módulos-funcionais-segurança-file-transfer-server-e-regras-de-negócio)
   * [Hardening de Permissões, Escrita Atômica e Anti-Symlink](#hardening-de-permissões-escrita-atômica-e-anti-symlink)
   * [Geração de Chaves, Preferências Modernas e Proteção contra Batch Injection](#geração-de-chaves-preferências-modernas-e-proteção-contra-batch-injection)
   * [Exportação com Resolução de Colisão de UIDs](#exportação-com-resolução-de-colisão-de-uids)
   * [Importação em Massa e Segregação Estrita de Ultimate Trust](#importação-em-massa-e-segregação-estrita-de-ultimate-trust)
   * [Criptografia e Descriptografia Blindada para File Transfer Server](#criptografia-e-descriptografia-blindada-para-file-transfer-server)
   * [Inspeção Forense com Resolução Amigável de Nome](#inspeção-forense-com-resolução-amigável-de-nome)
   * [Renovação de Validade Sem Deadlock (Multi-Subkey)](#renovação-de-validade-sem-deadlock-multi-subkey)
   * [Deleção Segura Individual e em Massa com Concorrência (`flock`)](#deleção-segura-individual-e-em-massa-com-concorrência-flock)
7. [Suite de Testes Automatizados E2E (`testGpgManager.sh` - 25 Baterias)](#-suite-de-testes-automatizados-e2e-testgpgmanagersh---25-baterias)
8. [Pipeline de Build, Empacotamento e GMUD (`buildRelease.sh`)](#-pipeline-de-build-empacotamento-e-gmud-buildreleasesh)
9. [Hardening Operacional: Conta Dedicada (`svc_gpg`), Sudoers e `auditd`](#-hardening-operacional-conta-dedicada-svc_gpg-sudoers-e-auditd)
10. [Licença](#-licença)

---

## 🛠 Componentes da Suite

| Script / Arquivo | Função / Propósito | Permissão Recomendada |
| :--- | :--- | :---: |
| **`bin/gpgManager.sh`** | Orquestrador principal. Contém toda a lógica de ciclo de vida de chaves, criptografia File Transfer Server, exportação/importação atômica, hardening e inspeção. | `750` |
| **`build/buildRelease.sh`** | Pipeline DevSecOps de compilação, validação sintática estática (`bash -n`), Quality Gate E2E (25 testes), staging (`umask 077`) e empacotamento com hash SHA256. | `750` |
| **`tests/testGpgManager.sh`** | Suíte de testes automatizados E2E, injeção de falhas e segurança (25 baterias) rodando em sandbox `GNUPGHOME` isolada. | `750` |
| **`config/nomes.txt`** | Arquivo modelo com lista de identidades/titulares para geração de pares de chaves em lote. | `640` |
| **`BUILD_INFO`** | Manifesto criptográfico gerado automaticamente durante o build, registrando proveniência do pacote, ambiente e hashes internos. | `640` |

---

## 🔄 Matriz de Compatibilidade de Motores GnuPG

A suíte analisa dinamicamente o binário `gpg` em tempo de execução via `detect_gpg_version()` e ajusta os subcomandos e argumentos conforme a tabela abaixo:

| Funcionalidade | GnuPG 2.0.x (ex: Oracle Linux 7) | GnuPG 2.2.x / 2.3.x / 2.4+ (ex: RHEL 8/9, Debian) |
| :--- | :--- | :--- |
| **Engine Detectada** | `2.0` | `2.2` |
| **Arquitetura de Keyring** | Arquivos legados `pubring.gpg` e `secring.gpg` | Arquivo unificado `pubring.kbx` + diretório `private-keys-v1.d/` |
| **Exibição de Validade** | Requer `--list-options show-uid-validity` | Nativo na saída tabular de chaves |
| **Modo Batch / Pinentry** | `--batch --no-tty` direto | `--batch --pinentry-mode loopback` |
| **Proteção contra Zip Bomb** | Via limites de processo do SO (`ulimit`) | Nativo via `--max-output 2147483648` (2 GB) |
| **Curvas Elípticas (Ed25519)** | Não suportado (rejeição graciosa e bloqueio seguro) | Totalmente suportado (par de assinatura Ed25519 e cifragem Cv25519) |
| **Renovação de Validade** | `printf \| gpg --status-fd 2 --command-fd 0 --edit-key` | `gpg --quick-set-expire <FPR> <PRAZO>` por subchave individual |
| **Deleção de Chaves** | `--delete-secret-and-public-key` em chamada única | `--delete-secret-keys` (com fallback `!`) seguido de `--delete-keys` |

---

## 📂 Estrutura do Pacote e Arquitetura de Diretórios

Ao extrair o tarball de distribuição (`gpg-manager-1.0.0.tar.gz`), a seguinte árvore de diretórios é disponibilizada:

```text
gpg-key-manager/
├── bin/
│   └── gpgManager.sh            # Orquestrador Executável Principal
├── build/
│   └── buildRelease.sh          # Script para instalação em servidores
├── tests/
│   └── testGpgManager.sh        # Suíte de Homologação, Segurança e Testes Negativos (25 testes)
├── config/
│   └── nomes.txt                # Lista de entrada modelo para geração em lote
├── BUILD_INFO                   # Manifesto de proveniência e integridade SHA256
└── README.md                    # Manual operacional e guia de bolso
```

---

## 🚀 Instalação e Pré-requisitos

### Pré-requisitos de Sistema

* **Sistemas Operacionais:** Oracle Linux 7+, RHEL 7+, CentOS 7+, AlmaLinux 8/9, Rocky Linux 8/9 ou Debian 11/12+.

* **Shell:** GNU Bash 4.2 ou superior.

* **Utilitários do Sistema:** `gpg` (GnuPG 2.0+), `awk`, `sed`, `grep`, `flock` (`util-linux`), `coreutils` (`mktemp`, `stat`, `cmp`, `sha256sum`, `chmod`, `date`, `tr`).

* **Entropia Recomendada (Ambientes Virtualizados):** `rng-tools` (`rngd`) ativo para acelerar geração de chaves RSA em lote no GnuPG 2.0.x.

### Descompactação e Configuração de Permissões

```bash
# 1. Extrair o pacote de release oficial
tar -xzf gpg-manager-1.0.0.tar.gz
cd gpg-manager-1.0.0

# 2. Assegurar as permissões corporativas estritas
chmod 750 bin/gpgManager.sh build/buildRelease.sh tests/testGpgManager.sh
chmod 640 config/nomes.txt README.md BUILD_INFO
```

---

## 💻 Guia de Operação do `gpgManager.sh`

### Modo 1: Interface Interativa de Terminal (TUI)

Quando disparado sem nenhum argumento de linha de comando, o script abre a interface de terminal estruturada:

```bash
./bin/gpgManager.sh
```

#### Menu Principal Interativo

```text
======================================================================
   GERENCIAMENTO DE CHAVES GPG BY MARCELO SOARES
======================================================================
  Ambiente Detectado : GnuPG 2.2.40 (Engine Automática: v2.2.x)
----------------------------------------------------------------------
  PARÂMETROS ATUAIS:
   • E-mail padrão   : seuemail@seuprovedor.com.br
   • Algoritmo/Tam   : RSA (2048 bits)
   • Lista (Geração) : nomes.txt   | Expiração : 1y
   • Dir. Exportação : chaves_exportar/ (Dir:755 | Pub:644 | Priv:600)
   • Dir. Importação : chaves_importar/
   • Arquivo de Log  : ~/.gnupg/logs/gpgManager.log
======================================================================
  OPERAÇÕES DE CICLO DE VIDA DE CHAVES:
   [1] CRIAR Chaves em Massa (a partir de 'nomes.txt')
   [2] EXPORTAR Chaves Públicas (.txt) e Privadas (.asc)
   [3] IMPORTAR Chaves e Aplicar Ultimate Trust (Chaves Próprias)
   [4] ALTERAR Expiração / Validade de Par de Chaves
   [5] DELETAR Chaves (Individual ou Limpeza em Massa)
----------------------------------------------------------------------
  OPERAÇÕES CRIPTOGRÁFICAS DE ARQUIVOS:
   [6] CRIPTOGRAFAR Arquivo (Selecionar Destinatário/Chave Pública)
   [7] DESCRIPTOGRAFAR Arquivo (.gpg / .asc)
   [8] INSPECIONAR Pacotes Criptográficos de Arquivo
----------------------------------------------------------------------
  CONFIGURAÇÃO E AUDITORIA:
   [L] LISTAR Chaves e Níveis de Confiança no Keyring Atual
   [C] CONFIGURAR Variáveis / Parâmetros da Sessão
   [H] EXIBIR GUIA DE AJUDA E EXEMPLOS PRÁTICOS
   [0] Sair
======================================================================
```

---

### Modo 2: Modo Autônomo e Automação (CLI)

Para integração com eventos em servidores de transferência de arquivos (**File Transfer Server**), agendadores `cron`, esteiras CI/CD ou comandos diretos de administração, utilize as ações autônomas via `--action`:

#### Exemplos de Execução CLI

```bash
# 1. Gerar chaves em massa a partir de um arquivo customizado com algoritmo RSA 3072
./bin/gpgManager.sh --action generate --list /opt/dados/clientes.txt --key-type RSA --key-length 3072 --expire 2y

# 2. Exportar chaves com segregação estrita de permissões (Dir: 755, Pública: 644, Privada: 600)
./bin/gpgManager.sh --action export --export-dir /var/backups/gpg_keys --dir-perm 755 --file-perm 644 --priv-file-perm 600

# 3. Importar chaves e conceder Ultimate Trust [u] exclusivamente às chaves próprias (secret-keys)
./bin/gpgManager.sh --action import --import-dir /var/transfer/novas_chaves

# 4. Criptografar um arquivo financeiro especificando o destinatário (saída atômica AES256)
./bin/gpgManager.sh --action encrypt -f folha_pagamento.csv -O folha_pagamento.csv.gpg -r "ass01_gpg"

# 5. Descriptografar um arquivo recebido via File Transfer Server com verificação estrita de integridade (DECRYPTION_OKAY)
./bin/gpgManager.sh --action decrypt -f folha_pagamento.csv.gpg -O folha_pagamento_restaurada.csv

# 6. Inspecionar forensemente um arquivo criptografado e ver o nome amigável do dono
./bin/gpgManager.sh --action inspect -f folha_pagamento.csv.gpg

# 7. Renovar o prazo de validade de uma chave para 6 meses
./bin/gpgManager.sh --action expire --target "ass01_gpg" --expire "6m"

# 8. Deletar uma chave específica sem confirmação interativa
./bin/gpgManager.sh --action delete-one --target "legado_gpg" --yes

# 9. Limpar integralmente o chaveiro (deleção em massa não interativa)
./bin/gpgManager.sh --action delete-all --yes
```

---

### Matriz Completa de Flags e Parâmetros

| Flag | Argumento | Padrão | Descrição |
| :--- | :--- | :--- | :--- |
| `-a, --action` | `<AÇÃO>` | *Nenhum* | `generate`, `export`, `import`, `encrypt`, `decrypt`, `inspect`, `expire`, `delete-one`, `delete-all`, `list`. |
| `-f, --file-in` | `<CAMINHO>` | *Vazio* | Arquivo de entrada para cifragem, decifragem ou inspeção forense. |
| `-O, --file-out` | `<CAMINHO>` | `<ARQ>.gpg` | Arquivo de saída para operações criptográficas. |
| `-r, --recipient` | `<DEST>` | *Interativo* | Nome, UID ou Fingerprint do destinatário na criptografia. |
| `--target` | `<FPR\|UID>` | *Interativo* | Alvo para as ações `delete-one` ou `expire`. |
| `-p, --expire` | `<PRAZO>` | `1y` | Período de validade da chave (ex: `0`, `30d`, `6m`, `1y`, `2y`). |
| `--key-type` | `<TIPO>` | `RSA` | Algoritmo assimétrico (`RSA` ou `ED25519`). |
| `--key-length` | `<BITS>` | `2048` | Tamanho da chave RSA (`2048`, `3072`, `4096`). |
| `-e, --email` | `<EMAIL>` | `seuemail@...` | Endereço de e-mail institucional associado ao UID gerado. |
| `-l, --list` | `<ARQUIVO>` | `nomes.txt` | Arquivo contendo os nomes das chaves a serem criadas. |
| `-o, --export-dir` | `<DIR>` | `chaves_exportar` | Pasta destino da exportação dos arquivos `.txt` e `.asc`. |
| `-i, --import-dir` | `<DIR>` | `chaves_importar` | Pasta origem para leitura e importação das chaves. |
| `--file-perm` | `<OCTAL>` | `644` | Permissão octal aplicada às chaves públicas (`.txt`) e envelopes cifrados. |
| `--priv-file-perm` | `<OCTAL>` | `600` | Permissão octal restrita aplicada às chaves privadas exportadas (`.asc`). |
| `--dir-perm` | `<OCTAL>` | `755` | Permissão octal aplicada aos diretórios criados. |
| `--log` | `<ARQUIVO>` | `~/.gnupg/logs/...` | Caminho do arquivo de auditoria contínua de operações. |
| `-y, --yes` | *Nenhum* | `false` | Responde afirmativamente às confirmações de risco. |
| `-h, --help` | *Nenhum* | - | Exibe o manual de ajuda rápida de linha de comando. |

---

## ⚙ Módulos Funcionais, Segurança File Transfer Server e Regras de Negócio

### Hardening de Permissões, Escrita Atômica e Anti-Symlink

Para eliminar janelas de exposição local (TOCTOU) e *Symlink Attacks* em diretórios compartilhados de transferência de arquivos:

* **`umask 077` Global e `PATH` Isolado:** Todos os arquivos criados pelo script nascem com permissão restritiva `600` antes mesmo de qualquer chamada `chmod`.

* **Escrita Atômica (`.gpg_tmp_XXXXXX` + `mv -f`):** Na exportação de chaves, criptografia e descriptografia, os dados são gravados em um arquivo temporário oculto no mesmo diretório de destino e renomeados atomicamente com `mv -f` apenas após confirmação de sucesso.

* **Proteção Anti-Symlink (`validate_safe_output_path`):** O script rejeita qualquer tentativa de ler ou sobrescrever links simbólicos tanto nos arquivos de entrada/saída quanto nos arquivos de log.

### Geração de Chaves, Preferências Modernas e Proteção contra Batch Injection

* **Preferências Criptográficas Fortes:** As chaves geradas embutem explicitamente `Preferences: SHA512 SHA384 SHA256 AES256 AES192 AES ZLIB BZIP2 ZIP Uncompressed`

* **Sanitização Estendida:** `sanitize_batch_field` e `sanitize_name_field` removem quebras de linha e caracteres de controle/delimitadores (`\r, \n, :, =, <, >, @`) antes de interpolar no bloco *Heredoc* do GnuPG.

### Exportação com Resolução de Colisão de UIDs

* **Tratamento de Colisão de Nomes:** Caso existam no chaveiro duas ou mais chaves com o mesmo UID descritivo, o orquestrador detecta a duplicação em tempo de execução e anexa o KeyID ao arquivo (`<NOME>_<KEYID>.txt` e `<NOME>_<KEYID>.asc`).

### Importação em Massa e Segregação Estrita de Ultimate Trust

* **Prevenção contra Keyring Poisoning:** O nível `6` (*Ultimate Trust*) no `trustdb` é aplicado exclusivamente às chaves próprias do servidor (identificadas via `--list-secret-keys`). Chaves públicas de parceiros externos importadas a partir de arquivos `.txt` permanecem sem *Ultimate Trust* indevido.

### Criptografia e Descriptografia Blindada para File Transfer Server

* **Imunidade a Option Injection (`--`):** Todas as chamadas do GnuPG protegem os caminhos de arquivo com `--`.

* **Validação Estrita de Status (`DECRYPTION_OKAY`) e Anti-Zip Bomb:** A descriptografia exige `[GNUPG:] DECRYPTION_OKAY`, rejeita `[GNUPG:] DECRYPTION_FAILED` e aplica `--max-output` no GnuPG 2.2+.

### Inspeção Forense com Resolução Amigável de Nome

A função `func_inspect_packets` inspeciona os cabeçalhos de um arquivo criptografado via `gpg --batch --list-packets --`, mantendo independência de localidade via `LC_ALL=C` e correlacionando o KeyID com o UID amigável no chaveiro local.

### Renovação de Validade Sem Deadlock (Multi-Subkey)

* **GnuPG 2.0.x:** Executa a sequência de subcomandos via `--status-fd 2 --command-fd 0 --no-tty --edit-key`.

* **GnuPG 2.2 / 2.3 / 2.4+:** Executa `--quick-set-expire` na chave primária e em cada subchave.

### Deleção Segura Individual e em Massa com Concorrência (`flock`)

* Operações que alteram o chaveiro ou cifram arquivos adquirem um lock exclusivo via `flock` em `${GNUPGHOME}/.gpgManager.lock`.

---

## 🧪 Suite de Testes Automatizados E2E (`testGpgManager.sh` - 25 Baterias)

O `testGpgManager.sh` é a suíte de testes de conformidade criptográfica, segurança e injeção de falhas que atua como *Quality Gate* da aplicação.

### Matriz das 25 Baterias de Testes

| Bateria | Escopo do Teste | Validação / Asserções de Sucesso |
| :---: | :--- | :--- |
| **01** | Geração em massa e log hardened | Código de saída `0`, criação automática de pastas pai de log (`700`), arquivo de log (`600`) e contagem exata de pares. |
| **02** | Exportação e permissões 755/644/600 | Validação dos 4 arquivos (.txt/.asc) criados atomicamente e checagem estrita de permissões via `stat -c %a`. |
| **03** | Proteção de UID duplicado | Geração de 2 pares com o mesmo UID e garantia de sufixo `_KEYID` nos nomes exportados. |
| **04** | Deleção em massa (`delete-all`) | Expurgo total das chaves e confirmação de saldo `0` públicas e `0` privadas. |
| **05** | Importação e Ultimate Trust | Reimportação de chaves próprias e verificação de confiança `[u]` ativa no `trustdb`. |
| **06** | Criptografia de arquivo | Cifragem AES256 com saída automática, parâmetro `-O` customizado e conferência de permissão `644`. |
| **07** | Inspeção forense de pacotes | Identificação do pacote assimétrico RFC e resolução do nome amigável da chave pública. |
| **08** | Descriptografia de arquivo | Decifragem atômica completa e comparação byte a byte (`cmp -s`) garantindo integridade 100%. |
| **09** | Alteração de expiração (`expire`) | Execução com timeout de 15s e confirmação de mudança real no timestamp Epoch do chaveiro. |
| **10** | Parametrização RSA 3072/4096 | Criação de par com 3072 bits e auditoria de campo do chaveiro confirmando o tamanho. |
| **11** | Tratamento de Ed25519 | Rejeição segura no GnuPG 2.0.x ou criação com curvas modernas no GnuPG 2.2+ (RHEL 8/9, Debian). |
| **12** | Deleção individual seletiva | Remoção cirúrgica de uma chave com verificação de sobrevivência das demais chaves. |
| **13** | Testes negativos de parser CLI | Bloqueio de flags sem argumentos, permissões octais inválidas (`--file-perm` / `--priv-file-perm`) e ações sem alvos. |
| **14** | Falha: Listas vazias/inexistentes | Rejeição graciosa de arquivos ausentes e tolerância a arquivos compostos apenas por comentários. |
| **15** | Falha: Destino Read-Only | Tentativa de exportar em diretório `555` com tratamento antecipado de erro de I/O. |
| **16** | Falha: Importação vazia/ausente | Tratamento e saída com erro ao apontar para pastas inexistentes ou sem arquivos `.txt`/`.asc`. |
| **17** | Falha: Import de arquivo corrompido | Injeção de cabeçalho PGP falso/quebrado com validação de log de falha. |
| **18** | Falha: Deleção de chave inexistente | Comando `delete-one` contra UID inexistente retornando código de erro apropriado. |
| **19** | Matriz de falhas criptográficas | Tentativas com arquivos inexistentes, destinatários inválidos e payloads decifrados falsos. |
| **20** | Shell Command Injection | Injeção de subshells (`$(touch ...)`, `;`, backticks) no arquivo de lista sem execução. |
| **21** | GPG Batch Directive Injection | Injeção de diretivas de controle (`:Name-Email=evil@...`) no arquivo de lista sem sobrescrita de metadados. |
| **22** | GPG Option Injection (File Transfer Server) | Decifragem segura de arquivo malicioso nomeado `--list-keys.gpg` validando proteção de delimitador `--`. |
| **23** | Defesa contra Symlink Attack | Bloqueio de tentativa de sobrescrever arquivo crítico do sistema via link simbólico passado em `-O`. |
| **24** | Segregação de Ultimate Trust | Confirmação de que chaves públicas externas (`.txt` avulso) NÃO recebem Ultimate Trust `[u]`, mantendo capacidade de cifragem. |
| **25** | Documentação CLI e `NO_COLOR` | Validação de `--help`, `--help-ext` e supressão de sequências ANSI quando `NO_COLOR=1`. |

#### Como Executar os Testes

```bash
./tests/testGpgManager.sh ./bin/gpgManager.sh
```

---

## 📦 Pipeline de Build, Empacotamento e GMUD (`buildRelease.sh`)

O `build/buildRelease.sh` executa a validação sintática (`bash -n`), roda obrigatoriamente as *25 baterias do Quality Gate E2E* em sandbox isolada e gera o pacote `dist/gpg-manager-<VERSAO>.tar.gz` acompanhado do manifesto `BUILD_INFO` e hash `.sha256`.

```bash
# Gerar a release oficial na versão padrão (1.0.0)
./build/buildRelease.sh

# Ou informar uma versão explícita
./build/buildRelease.sh 1.6.1
```

---

## 🛡 Hardening Operacional: Conta Dedicada (`svc_gpg`), Sudoers e `auditd`

Para eliminar o risco de escalada de privilégio para `root` via manipulação de caminhos de arquivos, **nunca execute a operação diária como `root`**. Crie uma conta de serviço dedicada (`svc_gpg`):

```bash
useradd -r -m -d /var/lib/gpgmanager -s /sbin/nologin svc_gpg
chmod 700 /var/lib/gpgmanager
```

### 1. Configuração do `/etc/sudoers.d/gpgmanager`

Restringe a execução ao usuário `svc_gpg` e confina os caminhos permitidos para as pastas do File Transfer Server:

```sudoers
Cmnd_Alias GPG_OPS = \
    /opt/gpg-manager/bin/gpgManager.sh --action list, \
    /opt/gpg-manager/bin/gpgManager.sh --action inspect -f /var/servu/incoming/*, \
    /opt/gpg-manager/bin/gpgManager.sh --action encrypt -f /var/servu/staging/* -O /var/servu/outgoing/* -r [a-zA-Z0-9_-]*, \
    /opt/gpg-manager/bin/gpgManager.sh --action decrypt -f /var/servu/incoming/* -O /var/servu/decrypted/*, \
    /opt/gpg-manager/bin/gpgManager.sh --action generate --list /opt/gpg-manager/config/nomes.txt, \
    /opt/gpg-manager/bin/gpgManager.sh --action import --import-dir /var/servu/keys_import

%gpgops ALL=(svc_gpg) NOPASSWD: GPG_OPS

Defaults!GPG_OPS env_reset
Defaults!GPG_OPS !env_keep
Defaults!GPG_OPS noexec
```

### 2. Monitoramento de Integridade e Auditoria (`auditd`)

Adicione ao arquivo `/etc/audit/rules.d/gpgmanager.rules`:

```auditd
# Monitora execuções do script orquestrador
-w /opt/gpg-manager/bin/gpgManager.sh -p x -k gpg_script_execution

# Monitora tentativas de escrita, modificação ou exclusão nos arquivos da suíte
-w /opt/gpg-manager/bin/ -p wa -k gpg_script_tampering
-w /opt/gpg-manager/config/ -p wa -k gpg_config_tampering

# Monitora acessos diretos ao chaveiro da conta de serviço dedicada
-w /var/lib/gpgmanager/.gnupg/ -p wa -k gpg_keyring_tampering
```

---

## 📜 Licença

Este projeto está sob a licença [MIT](LICENSE).

---

*Desenvolvido por **Marcelo Soares** | Especialista em Segurança da Informação e Computação Forense.*
