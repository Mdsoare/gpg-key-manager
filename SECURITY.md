# Política de Segurança

## Versões Suportadas

Apenas a versão mais recente da branch `main` recebe atualizações de segurança e correções ativas.

| Versão | Suportada          |
| ------ | ------------------ |
| main   | :white_check_mark: |

## Reportando uma Vulnerabilidade

Caso identifique uma vulnerabilidade de segurança neste projeto, utilize o recurso de **Private Vulnerability Reporting** disponível na aba [Security](../../security/advisories/new) deste repositório.

Pedimos que **não** abra *Issues* públicas para relatar falhas de segurança antes que sejam avaliadas e corrigidas.

## Boas Práticas Operacionais

* **Segregação de Segredos:** Nunca versione chaves privadas (`.asc`), diretórios `GNUPGHOME` reais, senhas ou arquivos de log operacionais no repositório ou em artefatos públicos de release.
* **Verificação de Integridade:** Sempre valide o checksum `SHA256` (`sha256sum -c`) e o manifesto `BUILD_INFO` antes de promover pacotes `.tar.gz` para ambientes de homologação ou produção.
* **Privilégio Mínimo:** Execute o orquestrador em produção sob conta de serviço dedicada com `umask 077` e permissões restritas nos diretórios de trabalho.
