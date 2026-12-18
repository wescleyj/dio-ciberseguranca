# Checklist Prático de Hardening e Defesa de Autenticação

Use este checklist para revisar a postura de segurança de servidores Linux/Windows, serviços de transferência de arquivos, compartilhamentos SMB e aplicações web antes de colocá-los em produção.

---

## 1. Política de Credenciais e Identidade
- [ ] Comprimento mínimo de senha configurado (>= 12 caracteres, incentivando *passphrases*).
- [ ] Verificação contra dicionários de senhas comuns/vazadas habilitada (`pam_pwquality`, filtro de senhas no AD ou aplicação).
- [ ] Contas padrão (`admin`, `root`, `guest`, `test`) renomeadas, desabilitadas ou protegidas com credenciais únicas e fortes.
- [ ] Senhas únicas por serviço (sem reutilização entre contas de serviço e usuários humanos).
- [ ] Autenticação Multifator (MFA) ativa para acessos administrativos, VPN e portais web.

## 2. Prevenção Contra Tentativas Automatizadas
- [ ] Bloqueio temporário progressivo (*account lockout* / *exponential backoff*) configurado para evitar abuso e minimizar risco de DoS.
- [ ] Limitação de taxa (*rate limiting*) aplicada em reverse proxy/WAF para rotas de login.
- [ ] **Fail2Ban** ou **CrowdSec** instalado, ativo e monitorando logs de SSH, FTP, web e autenticação.
- [ ] Tokens anti-CSRF e verificação adaptativa (ex.: CAPTCHA após múltiplas falhas) presentes em formulários web.

## 3. Hardening de Transferência de Arquivos (FTP → SFTP)
- [ ] Serviço FTP em texto claro desativado ou substituído por **SFTP** (via SSH) / **FTPS** (TLS explícito).
- [ ] Login anônimo desabilitado (`anonymous_enable=NO`).
- [ ] Usuários confinados aos diretórios permitidos (`chroot_local_user=YES`).
- [ ] Restrição de usuários autorizados via lista explícita (`userlist_enable=YES`).
- [ ] Criptografia TLS forçada para controle e dados caso FTP legado ainda seja necessário.

## 4. Hardening de Aplicações Web
- [ ] HTTPS obrigatório em todas as páginas com redirecionamento automático e cabeçalho HSTS.
- [ ] Mensagens de erro de login genéricas (sem confirmar se o usuário existe).
- [ ] Senhas armazenadas com **Argon2id**, `scrypt` ou `bcrypt` com *salt* exclusivo.
- [ ] Cookies de sessão configurados com `HttpOnly`, `Secure` e `SameSite`.
- [ ] Versões do servidor web, framework e dependências mantidas atualizadas.

## 5. Hardening de Compartilhamentos SMB
- [ ] **SMBv1** totalmente desativado (`server min protocol = SMB3` no Samba).
- [ ] Criptografia SMB exigida (`smb encrypt = required`).
- [ ] Portas `139` e `445` bloqueadas na borda/internet e segmentadas internamente por VLAN/firewall.
- [ ] Acesso anônimo e listagem de usuários desabilitados (`restrict anonymous = 2`, `map to guest = never`).
- [ ] Permissões de compartilhamento seguindo o princípio do menor privilégio (`valid users`, `read only` quando aplicável).
- [ ] Uso de Kerberos priorizado em vez de NTLM em ambientes Active Directory.

## 6. Monitoramento, Logs e Resposta a Incidentes
- [ ] Logs de autenticação centralizados em SIEM ou coletor seguro (com retenção definida).
- [ ] Alertas configurados para picos de falhas de login por IP e falhas distribuídas em várias contas (*password spraying*).
- [ ] Alerta específico para login bem-sucedido após múltiplas falhas consecutivas na mesma origem/conta.
- [ ] Revisão periódica de contas ativas, privilégios administrativos e acessos inativos.
- [ ] Backup testado e plano de resposta a incidentes atualizado.
