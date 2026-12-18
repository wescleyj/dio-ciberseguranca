# Auditoria de Robustez de Credenciais e Hardening de Serviços

Estudo de caso educacional desenvolvido como entregável do **Bootcamp de Cibersegurança da DIO (Digital Innovation One)**, com foco na **avaliação de políticas de autenticação** (FTP, aplicação Web/DVWA e SMB) e na aplicação de **medidas defensivas e hardening**.

> [!IMPORTANT]
> **Aviso de Uso Estritamente Educacional e Ético:** Todo o material, topologia Docker, listas de exemplo e comandos de referência aqui documentados destinam-se exclusivamente ao aprendizado em **ambientes 100% isolados, controlados e sob autorização explícita do proprietário**. Executar testes de autenticação contra sistemas de terceiros sem permissão é ilegal e viola princípios básicos de ética em segurança da informação.

---

## 1. Visão Geral do Estudo de Caso

Em ambientes corporativos reais, credenciais fracas, reutilizadas ou padronizadas continuam entre os principais vetores de comprometimento inicial. Este estudo de caso apresenta:

1. Uma **topologia de laboratório leve em Docker Compose** (rede bridge interna, sem exposição de portas no host) como alternativa moderna às máquinas virtuais tradicionais (Kali Linux e Metasploitable 2 no VirtualBox).
2. Um **guia técnico de referência** para auditoria autorizada de serviços de autenticação utilizando `nmap` (mapeamento de superfície de exposição) e `medusa` (verificação de conformidade contra senhas fracas em FTP, formulários HTTP e SMB).
3. Uma análise aprofundada de **defesa, mitigação e hardening** para cada protocolo avaliado, acompanhada de um [checklist prático para administradores](./docs/hardening-checklist.md).

---

## 2. Arquitetura do Laboratório Isolado

No desafio clássico da formação, utilizam-se duas VMs no VirtualBox (uma estação de análise com Kali Linux e um alvo intencionalmente vulnerável, como Metasploitable 2). A adaptação abaixo substitui VMs pesadas por containers leves conectados a uma rede Docker marcada como `internal: true`:

```mermaid
flowchart LR
    subgraph host["Host Local (Sem portas publicadas)"]
        subgraph net["Rede Docker: lab_isolada (172.30.0.0/24 | internal: true)"]
            A["auditoria-lab\n172.30.0.100\n(kali-rolling)"]
            F["ftp-lab\n172.30.0.10\n(vsftpd :21)"]
            W["web-lab\n172.30.0.20\n(DVWA :80)"]
            S["smb-lab\n172.30.0.30\n(Samba :139/:445)"]
        end
    end
    A --- F
    A --- W
    A --- S
```

### Por que `internal: true` e sem `ports:`?
- **`internal: true`**: bloqueia roteamento para fora do host/internet, evitando tráfego acidental para redes externas.
- **Ausência de `ports:`**: nenhum serviço do laboratório fica exposto na interface de rede do host ou da LAN local.
- **Credenciais fictícias**: as listas em `wordlists/` contêm apenas exemplos sintéticos para fins didáticos.

### Estrutura de Arquivos

```text
01-auditoria-credenciais-medusa/
├── README.md                     # Este guia técnico
├── docker-compose.yml            # Topologia isolada do laboratório
├── docs/
│   └── hardening-checklist.md    # Checklist defensivo prático para sysadmins
└── wordlists/
    ├── users.txt                 # Lista fictícia de usuários de exemplo
    └── passwords.txt             # Lista fictícia de senhas fracas de exemplo
```

### Como Reproduzir o Laboratório (Opcional)

```bash
cd 01-auditoria-credenciais-medusa
docker compose up -d
```

Para instalar as ferramentas de auditoria dentro do container de análise isolado:

```bash
docker compose exec auditoria-lab bash -c "apt-get update && apt-get install -y nmap medusa ftp smbclient curl"
```

Ao finalizar os estudos, **sempre remova** os containers e volumes temporários:

```bash
docker compose down -v
```

---

## 3. Guia Técnico de Auditoria de Serviços de Autenticação

Os comandos abaixo servem como **referência técnica** para auditorias autorizadas em laboratório, explicando cada parâmetro e como interpretar as saídas obtidas.

### 3.1. Reconhecimento de Superfície com `nmap`

Antes de validar qualquer política de credencial, o auditor identifica quais serviços estão ativos e suas respectivas versões.

**Sintaxe de referência:**

```bash
nmap -sV -sC -p 21,80,139,445 172.30.0.0/24
```

| Flag | Finalidade Técnica |
|---|---|
| `-sV` | Detecção de versão dos serviços escutando nas portas abertas |
| `-sC` | Execução de scripts padrão seguros (NSE *default*) para coleta de metadados |
| `-p 21,80,139,445` | Restringe a varredura às portas dos serviços em escopo (FTP, HTTP e SMB) |
| `172.30.0.0/24` | Sub-rede isolada definida no `docker-compose.yml` |

**Como interpretar os resultados:**
- Portas em estado `open` indicam superfície acessível na rede interna.
- Banners com versões antigas (ex.: `vsftpd 2.3.4`, `Samba 3.x` ou servidores HTTP desatualizados) devem ser priorizados para atualização/correção.
- Em auditorias reais, qualquer porta desnecessária (como FTP exposto em produção) é registrada como achado de **superfície de exposição excessiva**.

---

### 3.2. Auditoria de Políticas de Senha em FTP (`medusa -M ftp`)

O protocolo **FTP** transmite credenciais e dados em **texto claro** e não possui bloqueio nativo de tentativas repetidas na maioria das configurações padrão.

**Sintaxe de referência:**

```bash
medusa -h 172.30.0.10 -U /lab/wordlists/users.txt -P /lab/wordlists/passwords.txt -M ftp -t 4 -f
```

| Flag | Finalidade Técnica |
|---|---|
| `-h` | Endereço IP ou hostname do alvo autorizado |
| `-U` | Caminho da lista de usuários de teste |
| `-P` | Caminho da lista de senhas de teste |
| `-M ftp` | Seleciona o módulo FTP do Medusa |
| `-t 4` | Define 4 conexões paralelas (em auditorias, use baixa concorrência para evitar indisponibilidade) |
| `-f` | Interrompe a execução para a conta assim que uma correspondência for encontrada |

**Como interpretar os resultados:**
- Saídas com `ACCOUNT FOUND` / `[SUCCESS]` confirmam que uma conta aceitou uma senha presente na lista de senhas fracas — evidenciando falha na política de complexidade e/ou ausência de bloqueio de tentativas.
- A ausência de atraso progressivo (`421 Too many connections`) ou desconexão automática após falhas consecutivas indica falta de *rate limiting*.

---

### 3.3. Auditoria de Formulário Web / DVWA (`medusa -M web-form`)

Aplicações web com formulários de login customizados exigem análise prévia dos parâmetros HTTP (`POST`), nomes dos campos e mensagem de falha retornada pelo servidor.

**Sintaxe de referência:**

```bash
medusa -h 172.30.0.20 -u admin -P /lab/wordlists/passwords.txt -M web-form \
  -m FORM:"login.php" \
  -m FORM-DATA:"post?username=^USER^&password=^PASS^&Login=Login" \
  -m DENY-SIGNAL:"Login failed" \
  -t 2 -f
```

| Flag | Finalidade Técnica |
|---|---|
| `-u admin` | Testa uma conta específica de exemplo |
| `-M web-form` | Módulo para validação de formulários HTML |
| `-m FORM` | Caminho do endpoint de autenticação |
| `-m FORM-DATA` | Método (`post`) e estrutura dos parâmetros enviados pelo formulário |
| `-m DENY-SIGNAL` | Trecho presente na resposta HTTP que caracteriza falha de login |
| `-t 2` | Baixa concorrência para não sobrecarregar o servidor de aplicação |

> **Observação didática:** Em aplicações com **tokens anti-CSRF** (como versões mais recentes do DVWA em nível *medium/high*), validação simples sem sessão válida falha — demonstrando como controles anti-automação aumentam o custo de tentativas automatizadas.

**Como interpretar os resultados:**
- Qualquer resposta que **não** contenha o `DENY-SIGNAL` configurado deve ser inspecionada manualmente (evitando falsos positivos causados por códigos `302`, `429 Too Many Requests`, páginas de erro `500` ou bloqueios de WAF).
- Um retorno `429` ou desafio CAPTCHA indica que mecanismos defensivos de limitação de taxa estão atuando.

---

### 3.4. Auditoria e *Password Spraying* em SMB (`medusa -M smbnt`)

Em redes corporativas, serviços SMB (portas `139`/`445`) costumam estar integrados a diretórios de identidade. Quando há políticas de bloqueio de conta (*lockout*), testes tradicionais de múltiplas senhas por usuário travam contas; por isso, auditorias também avaliam resistência contra **password spraying** (uma única senha comum testada contra vários usuários).

**Sintaxe de referência:**

```bash
medusa -h 172.30.0.30 -U /lab/wordlists/users.txt -p "SenhaExemplo123" -M smbnt -t 2
```

| Flag | Finalidade Técnica |
|---|---|
| `-U` | Lista de usuários de referência |
| `-p` | Uma única senha comum (minúsculo `-p`), caracterizando o padrão *password spraying* |
| `-M smbnt` | Módulo de autenticação SMB/NTLM |
| `-t 2` | Concorrência reduzida |

**Como interpretar os resultados:**
- Múltiplas contas respondendo com sucesso para a mesma senha demonstram **reutilização de senhas** ou ausência de filtro contra senhas comuns/vazadas.
- Recomenda-se correlacionar o resultado com os logs do Samba (`log.smbd` / `journalctl`) para validar se as tentativas geraram alertas no ambiente de monitoramento (SIEM).

---

## 4. Defesa, Mitigação e Hardening por Serviço

### 4.1. Controles Transversais (Aplicáveis a Todos os Serviços)

1. **Políticas de Senhas Fortes (NIST SP 800-63B):**
   - Priorize comprimento (**mínimo de 12–14 caracteres** ou *passphrases*) em vez de regras artificiais de troca periódica sem indício de comprometimento.
   - Bloqueie senhas presentes em bases públicas de vazamentos (ex.: *Have I Been Pwned* / dicionários internos no Active Directory ou `pam_pwquality`).
2. **Bloqueio Progressivo e *Rate Limiting*:**
   - Aplique atrasos exponenciais (*exponential backoff*) ou bloqueio temporário por conta e/ou IP após um limite curto de falhas (ex.: 5 tentativas em 10 minutos).
   - Atenção ao equilíbrio: bloqueios permanentes sem expiração podem ser abusados para negação de serviço (DoS) contra contas válidas.
3. **Fail2Ban e CrowdSec:**
   - **Fail2Ban**: monitora logs (`auth.log`, `vsftpd.log`, logs de proxy/web) e cria regras dinâmicas no firewall (`nftables`/`iptables`) banindo origens com excesso de falhas.
   - **CrowdSec**: alternativa moderna com inteligência colaborativa de IPs maliciosos, *bouncers* para firewall/WAF/Nginx e integração nativa com containers Docker.
4. **Autenticação Multifator (MFA):**
   - Exija MFA (preferencialmente FIDO2/WebAuthn ou TOTP) em portais web, VPNs, SSH administrativo e qualquer serviço exposto externamente — neutralizando o impacto isolado de uma senha comprometida.
5. **Monitoramento e Observabilidade de Logs:**
   - Centralize logs de autenticação em SIEM (Wazuh, Elastic, Splunk ou Loki/Grafana).
   - Crie alertas para: pico de falhas de login no mesmo IP (*brute force*), falhas em múltiplos usuários com mesma origem/intervalo (*password spraying*), e login bem-sucedido logo após sequência de falhas.

---

### 4.2. Hardening de FTP

- **Substitua FTP por SFTP (SSH File Transfer Protocol) ou FTPS (TLS explícito):** o FTP tradicional trafega credenciais e conteúdo sem criptografia.
- Caso um sistema legado exija temporariamente `vsftpd`:
  - Desabilite login anônimo (`anonymous_enable=NO`).
  - Restrinja usuários ao próprio diretório (`chroot_local_user=YES`).
  - Ative TLS obrigatório (`ssl_enable=YES`, `force_local_logins_ssl=YES`, `force_local_data_ssl=YES`).
  - Desabilite contas de sistema e permita apenas usuários listados em `userlist_enable=YES`.
  - Habilite log detalhado (`xferlog_enable=YES`, `log_ftp_protocol=YES`) integrado ao Fail2Ban.

---

### 4.3. Hardening de Aplicações Web / Formulários de Login

- **Rate limiting no reverse proxy / WAF:** limite requisições `POST /login` por IP e por usuário (ex.: `limit_req_zone` no Nginx ou regras em Cloudflare/ModSecurity).
- **Respostas uniformes e seguras:** não diferencie "usuário inexistente" de "senha incorreta" para dificultar enumeração de contas.
- **Proteção contra automação e CSRF:** use tokens anti-CSRF e acione CAPTCHA adaptativo após poucas tentativas malsucedidas.
- **Armazenamento seguro de senhas:** utilize algoritmos lentos e resistentes a hardware dedicado (**Argon2id**, `scrypt` ou `bcrypt`) com *salt* exclusivo por usuário.
- **HTTPS obrigatório (HSTS):** nunca trafegue formulários de autenticação sobre HTTP puro.
- **Sessão e cookies:** defina `HttpOnly`, `Secure` e `SameSite=Lax/Strict`.

---

### 4.4. Hardening de SMB (Samba / Windows File Shares)

- **Desative SMBv1 completamente:** protocolo obsoleto e vulnerável a ataques graves de execução remota. No Samba, defina:
  ```ini
  [global]
     server min protocol = SMB3
     smb encrypt = required
     restrict anonymous = 2
     map to guest = never
  ```
- **Nunca exponha as portas `139`/`445` na internet:** restrinja acesso via VPN e regras estritas de firewall/segmentação VLAN.
- **Desative enumeração anônima:** impeça listagem de usuários e compartilhamentos sem autenticação prévia (`restrict anonymous = 2` e revisão de permissões *guest*).
- **Princípio do menor privilégio:** restrinja compartilhamentos por grupo/usuário (`valid users`), use `read only = yes` sempre que escrita não for necessária e audite contas de serviço com privilégio elevado.
- **Kerberos em vez de NTLM** sempre que possível em ambientes de domínio Active Directory.

---

## 5. Referências Educacionais

- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Brute Force Prevention](https://owasp.org/www-community/controls/Blocking_Brute_Force_Attacks)
- [NIST SP 800-63B — Digital Identity Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks)
- [Documentação Oficial do CrowdSec](https://docs.crowdsec.net/)
- [Documentação Oficial do Fail2Ban](https://github.com/fail2ban/fail2ban/wiki)
