# Entrega 4: auditoria e correção de vulnerabilidades

Auditoria do próprio helpdesk (segredos, autenticação, criptografia e exposição de entradas) e das dependências.
Seis achados foram corrigidos e comprovados por reteste. O relatório completo em ABNT acompanha a entrega (Word).

## 1. Problema e objetivo

Encontrar falhas no código das Entregas 1 a 3, classificá-las por risco, relacioná-las ao OWASP Top 10, ao OWASP ASVS 4.0.3
e à ISO/IEC 27002:2022, corrigi-las e provar a correção com testes repetíveis.

## 2. Ambiente e tecnologias

Windows, Python 3.14, `cryptography` 50.0.2, `defusedxml` 0.7.1 (nova), Bandit 1.9.4 e `pip-audit` 2.10.1
(`requirements-dev.txt`), `unittest`, SQLite, Git.

## 3. Ferramentas e justificativa

| Ferramenta | Uso |
|---|---|
| Revisão manual | Lógica de autenticação, erros, criptografia, segredos e entradas |
| Bandit | Análise estática: padrões inseguros no Python |
| `pip-audit` | Vulnerabilidades conhecidas nas dependências |
| `reproduzir_achados.py` | Reproduz as 6 falhas: `[VULNERAVEL]` antes, `[CORRIGIDO]` depois |
| `unittest` | 57 testes (14 novos) |

## 3.1 Matriz de achados

| ID | Achado | Risco | OWASP Top 10 (2021) / CWE | ASVS 4.0.3 | ISO/IEC 27002:2022 | Correção | Reteste |
|---|---|---|---|---|---|---|---|
| A1 | Leitor de XML do Nmap aceita entidades (XXE) | Médio | A05; CWE-611, CWE-776 | V5.5.2 | 8.28, 8.8 | `defusedxml` | Reprodução, Bandit B405/B314 → 0, `TestXmlSeguro` |
| A2 | Mensagem de conta bloqueada revela usuários | Médio | A07; CWE-204 | V2 (V2.2) | 8.5 | Mensagem única e mesmo custo de tempo | Reprodução, `TestEnumeracaoDeUsuarios` |
| A3 | Sem limite de tamanho (chamado de 5 MiB aceito) | Médio | A04; CWE-400 | V12.1.1 | 8.6, 8.28 | 64 KiB de texto, 128 KiB de arquivo, checagem antes de ler | Reprodução, testes de limite |
| A4 | Gravação sobrescrevia arquivo existente | Médio | A04; CWE-73 | V12 | 8.28, 8.3 | `open(..., "x")` | Reprodução, `test_nao_sobrescreve_arquivo_existente` |
| A5 | Sem registro de eventos | Médio | A09; CWE-778, CWE-117 | V7.2.1, V7.3.1 | 8.15 | `AuditoriaArquivo` (JSON, sem senhas, sanitizado) | Reprodução, `TestAuditoria` |
| A6 | Consulta de senhas vazadas aceita qualquer esquema de URL | Baixo | A10 (por analogia); CWE-22 | V5.2.6 | 8.28 | Só `https://`, `# nosec B310` justificado | Reprodução, Bandit B310 → 0, `TestEsquemaDaUrl` |

## 4. Implementação e instruções de execução

```
git pull
pip install -r requirements-dev.txt
python reproduzir_achados.py
python -m unittest -v
python -m bandit -r helpdesk
python -m pip_audit -r requirements.txt
```

O registro de auditoria fica em `dados/auditoria.log` (ou no caminho da variável `HELPDESK_AUDITORIA`) e não vai para o Git.

## 5. Testes e evidências (antes e depois)

| Indicador | Antes | Depois |
|---|---|---|
| `reproduzir_achados.py` | 6 de 6 vulneráveis | 0 de 6 |
| Bandit | 3 alertas (2 médios, 1 baixo) | 0 |
| Testes | 43 | 57 |
| `pip-audit` | sem vulnerabilidades | sem vulnerabilidades |

Capturas de tela em [evidencias](evidencias):
`01-reproduz-antes.png`, `02-bandit-antes.png`, `03-reproduz-depois.png`, `04-testes-depois.png`,
`05-bandit-depois.png`, `06-pipaudit-depois.png`.

## 6. Riscos, limitações e melhorias

| ID | Risco residual | Melhoria |
|---|---|---|
| R1 | Senha da chave via variável `HELPDESK_SENHA` | Só digitação sem eco ou cofre de segredos |
| R2 | `chmod 600` com efeito limitado no Windows | Permissões NTFS (`icacls`) |
| R3 | Contador de falhas não atômico | `UPDATE` único no SQLite |
| R4 | Comando `banco` mostra salt e hash sem login | Exigir analista e ocultar o hash |
| R5 | Bloqueio por conta permite negar acesso a um usuário | Limite por origem, atraso progressivo, MFA |
| R6 | Auditoria em arquivo local, sem proteção contra alteração nem rotação | Servidor de logs, encadeamento de hashes |
| R7 | Bandit e `pip-audit` só conhecem o que já foi publicado | Repetir a auditoria e fazer testes de intrusão autorizados |

## 7. Referências

OWASP Top 10:2021; OWASP ASVS 4.0.3; ISO/IEC 27002:2022; MITRE CWE; documentação do Bandit, do `pip-audit` e do `defusedxml`;
OWASP Cheat Sheets (XXE, Authentication, Logging). Lista completa no relatório em Word.

## 8. Apresentação

O relatório em ABNT (capa, contracapa, sumário e referências) está no documento Word da entrega.
