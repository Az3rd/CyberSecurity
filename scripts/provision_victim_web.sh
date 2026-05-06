#!/usr/bin/env bash
# =============================================================================
#  provision_victim_web.sh
#  Provisiona o servidor web INTENCIONALMENTE VULNERÁVEL para os labs de
#  Aplicações Web (Semanas 9-12).
#  Alvo: Ubuntu 24.04 LTS limpo
#  Referências:
#    - Moreno, "Pentest em Aplicações Web" (toda a Parte II)
#    - DELOITTE/FEBRABAN, módulos Desenvolvimento Seguro e Proteção de APIs
#    - Binnie, cap. 10 (SQL Injection)
# =============================================================================
#
#  COMO EXECUTAR
#  -------------
#    sudo bash provision_victim_web.sh                  # tudo
#    sudo bash provision_victim_web.sh --apps dvwa      # só DVWA
#    sudo bash provision_victim_web.sh --hardening on   # aplica defesas
#                                                       (para Semanas 9-12 fase B)
#
#  IMPORTANTE: Esta VM HOSPEDA SOFTWARE VULNERÁVEL DE PROPÓSITO. Nunca a exponha
#  fora da rede host-only do laboratório. O firewall padrão bloqueia tudo
#  exceto a rede 192.168.56.0/24.
# =============================================================================

set -euo pipefail

# ---- Configurações -------------------------------------------------------
VICTIM_IP="${VICTIM_IP:-192.168.56.20/24}"
LAB_INTERFACE="${LAB_INTERFACE:-enp0s8}"
LAB_NET="${LAB_NET:-192.168.56.0/24}"
APPS="${APPS:-dvwa,juiceshop,webgoat}"     # CSV
HARDENING="${HARDENING:-off}"              # on|off — fase B do exercício
DRY_RUN="${DRY_RUN:-false}"

# ---- Logging -------------------------------------------------------------
C_OK='\033[0;32m'; C_WARN='\033[0;33m'; C_ERR='\033[0;31m'; C_NC='\033[0m'
log()  { echo -e "${C_OK}[+]${C_NC} $*"; }
warn() { echo -e "${C_WARN}[!]${C_NC} $*"; }
err()  { echo -e "${C_ERR}[x]${C_NC} $*" >&2; }

run() {
    if [[ "$DRY_RUN" == "true" ]]; then echo "  DRYRUN> $*"
    else eval "$@"; fi
}

# ---- Args ----------------------------------------------------------------
while [[ $# -gt 0 ]]; do
    case "$1" in
        --apps)      APPS="$2"; shift 2 ;;
        --hardening) HARDENING="$2"; shift 2 ;;
        --ip)        VICTIM_IP="$2"; shift 2 ;;
        --dry-run)   DRY_RUN="true"; shift ;;
        -h|--help)   sed -n '2,30p' "$0"; exit 0 ;;
        *) err "Opção desconhecida: $1"; exit 1 ;;
    esac
done

require_root() { [[ $EUID -eq 0 ]] || { err "Execute como root"; exit 1; }; }

# ---- Pacotes base do servidor --------------------------------------------
install_stack() {
    log "Instalando stack LAMP + Docker"
    # Por que Docker: isolar cada app vulnerável em container facilita reset
    # entre aulas. DVWA roda nativo (PHP); Juice Shop e WebGoat em container.
    run "DEBIAN_FRONTEND=noninteractive apt-get update -qq"
    run "DEBIAN_FRONTEND=noninteractive apt-get install -y \
        apache2 mariadb-server php php-mysqli php-gd php-curl libapache2-mod-php \
        docker.io docker-compose-v2 \
        ufw fail2ban auditd \
        rsyslog logrotate"
    run "systemctl enable --now apache2 mariadb docker"
}

# ---- App: DVWA (Damn Vulnerable Web App) ---------------------------------
install_dvwa() {
    log "Instalando DVWA em /var/www/html/dvwa"
    # Por que DVWA: cobre ataques cobertos em [PWEB] e [LSS cap.10]:
    # SQLi, XSS, CSRF, file inclusion, command injection, upload, brute force.
    if [[ -d /var/www/html/dvwa ]]; then
        warn "DVWA já presente — pulando clone"
    else
        run "git clone --depth=1 https://github.com/digininja/DVWA /var/www/html/dvwa"
    fi

    # Configurar conexão DB
    cat >/var/www/html/dvwa/config/config.inc.php <<'PHP'
<?php
# Config DVWA — propositalmente fraco para os exercícios.
# Por que credenciais hardcoded: o exercício é ENCONTRAR essas falhas;
# refatorar com .env é tema da Semana 12.
$_DVWA = array();
$_DVWA[ 'db_server' ]   = '127.0.0.1';
$_DVWA[ 'db_database' ] = 'dvwa';
$_DVWA[ 'db_user' ]     = 'dvwa';
$_DVWA[ 'db_password' ] = 'p@ssw0rd';
$_DVWA[ 'db_port' ]     = '3306';
$_DVWA[ 'recaptcha_public_key' ]  = '';
$_DVWA[ 'recaptcha_private_key' ] = '';
$_DVWA[ 'default_security_level' ] = 'low';
$_DVWA[ 'default_phpids_level' ]   = 'disabled';
$_DVWA[ 'default_phpids_verbose' ] = 'false';
PHP

    # Banco e usuário
    run "mysql -e \"CREATE DATABASE IF NOT EXISTS dvwa;\""
    run "mysql -e \"CREATE USER IF NOT EXISTS 'dvwa'@'localhost' IDENTIFIED BY 'p@ssw0rd';\""
    run "mysql -e \"GRANT ALL PRIVILEGES ON dvwa.* TO 'dvwa'@'localhost'; FLUSH PRIVILEGES;\""

    # Permissões mínimas necessárias para o app funcionar — não é hardening,
    # é só não-quebrado. Hardening de filesystem entra no fase B.
    run "chown -R www-data:www-data /var/www/html/dvwa"
    run "chmod 777 /var/www/html/dvwa/hackable/uploads/"
    run "chmod 666 /var/www/html/dvwa/external/phpids/0.6/lib/IDS/tmp/phpids_log.txt 2>/dev/null || true"
}

# ---- App: OWASP Juice Shop -----------------------------------------------
install_juiceshop() {
    log "Instalando OWASP Juice Shop em container (porta 3000)"
    # Por que container: Juice Shop é Node + uma caverna de dependências;
    # imagem oficial é mantida.
    run "docker pull bkimminich/juice-shop:latest"
    run "docker rm -f juiceshop 2>/dev/null || true"
    run "docker run -d --restart=unless-stopped --name juiceshop \
        -p 3000:3000 bkimminich/juice-shop:latest"
}

# ---- App: WebGoat (Java) -------------------------------------------------
install_webgoat() {
    log "Instalando WebGoat em container (porta 8080)"
    run "docker pull webgoat/webgoat:latest"
    run "docker rm -f webgoat 2>/dev/null || true"
    run "docker run -d --restart=unless-stopped --name webgoat \
        -p 8080:8080 -p 9090:9090 webgoat/webgoat:latest"
}

# ---- Apache: configuração base (vulnerável por padrão na Fase A) --------
configure_apache() {
    log "Configurando Apache (modo Semana 9 — sem hardening ainda)"
    # ServerTokens Full e ServerSignature On são defaults em Ubuntu.
    # Em Fase A queremos que o aluno os DESCUBRA com nmap/nikto.
    if [[ "$HARDENING" == "off" ]]; then
        run "sed -i 's/^ServerTokens.*/ServerTokens Full/'      /etc/apache2/conf-available/security.conf"
        run "sed -i 's/^ServerSignature.*/ServerSignature On/'  /etc/apache2/conf-available/security.conf"
    fi
    run "systemctl restart apache2"
}

# ---- HARDENING (Fase B das semanas 9-12) ---------------------------------
apply_hardening() {
    log "Aplicando hardening (Fase B) — defesas para os labs"
    # Esta seção implementa controles do guia [FEBRABAN]:
    #   - Módulo Desenvolvimento Seguro (cabeçalhos HTTP, headers de segurança)
    #   - Módulo Monitoramento (auditd, fail2ban, logging centralizado)
    #   - Módulo Gestão de Identidades (políticas no Apache + ModSecurity)

    # 1) Cabeçalhos HTTP de segurança
    a2enmod headers ssl rewrite >/dev/null 2>&1 || true
    cat >/etc/apache2/conf-available/security-headers.conf <<'CONF'
# Cabeçalhos de segurança recomendados (OWASP Secure Headers Project)
# Por que: defesa contra XSS (CSP), clickjacking (X-Frame), MIME sniffing,
# vazamento de Referer, e força HTTPS quando disponível.
Header always set Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
Header always set X-Content-Type-Options "nosniff"
Header always set X-Frame-Options "DENY"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
Header always set Permissions-Policy "geolocation=(), microphone=(), camera=()"
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
# Esconder o servidor — [LSS cap. 1, "Invisibility Cloak"]
ServerTokens Prod
ServerSignature Off
TraceEnable Off
CONF
    a2enconf security-headers
    systemctl reload apache2

    # 2) ModSecurity + OWASP CRS — WAF do exercício da Semana 9
    # Por que CRS: regras OWASP padronizadas para SQLi, XSS, RCE, LFI.
    apt-get install -y libapache2-mod-security2 modsecurity-crs
    sed -i 's/SecRuleEngine DetectionOnly/SecRuleEngine On/' /etc/modsecurity/modsecurity.conf 2>/dev/null \
        || cp /etc/modsecurity/modsecurity.conf-recommended /etc/modsecurity/modsecurity.conf

    # 3) fail2ban para Apache (anti-brute force em formulários de login)
    cat >/etc/fail2ban/jail.d/apache-auth.local <<'CONF'
[apache-auth]
enabled  = true
port     = http,https
logpath  = /var/log/apache2/error.log
maxretry = 5
findtime = 300
bantime  = 3600
CONF
    systemctl restart fail2ban

    # 4) auditd — registro forense de operações em /etc, /var/www
    # Por que: requisito do módulo "Gestão de Registros e Auditoria" [FEBRABAN]
    cat >/etc/audit/rules.d/lab.rules <<'CONF'
-w /etc/passwd -p wa -k passwd_changes
-w /etc/shadow -p wa -k shadow_changes
-w /var/www/   -p wa -k web_modifications
-w /etc/apache2/ -p wa -k apache_config
CONF
    augenrules --load 2>/dev/null || true
    systemctl restart auditd

    log "Hardening aplicado. Reverta com: --hardening off + reset da VM via snapshot."
}

# ---- Firewall: limita acesso à rede do laboratório -----------------------
configure_firewall() {
    log "Configurando UFW — apenas $LAB_NET tem acesso"
    # Por que: impede acidentalmente expor app vulnerável fora do lab.
    # Esta é a única defesa que SEMPRE fica ligada, em qualquer fase.
    run "ufw --force reset"
    run "ufw default deny incoming"
    run "ufw default allow outgoing"
    run "ufw allow from $LAB_NET to any port 22 proto tcp comment 'SSH lab'"
    run "ufw allow from $LAB_NET to any port 80 proto tcp comment 'HTTP'"
    run "ufw allow from $LAB_NET to any port 443 proto tcp comment 'HTTPS'"
    run "ufw allow from $LAB_NET to any port 3000 proto tcp comment 'Juice Shop'"
    run "ufw allow from $LAB_NET to any port 8080 proto tcp comment 'WebGoat'"
    run "ufw --force enable"
}

# ---- Rede ----------------------------------------------------------------
configure_network() {
    log "Aplicando IP $VICTIM_IP em $LAB_INTERFACE"
    cat >/etc/netplan/99-lab.yaml <<EOF
network:
  version: 2
  ethernets:
    $LAB_INTERFACE:
      dhcp4: false
      addresses: [$VICTIM_IP]
EOF
    run "chmod 600 /etc/netplan/99-lab.yaml"
    run "netplan apply"
}

# ---- Sumário -------------------------------------------------------------
print_summary() {
    local ip_only="${VICTIM_IP%/*}"
    cat <<EOF

==============================================================================
  PROVISIONAMENTO VICTIM-WEB CONCLUÍDO
==============================================================================
  IP da vítima web:  $VICTIM_IP
  Hardening:         $HARDENING
  Apps instalados:   $APPS

  Endpoints disponíveis (a partir da rede $LAB_NET):
    DVWA       http://$ip_only/dvwa/setup.php   (rodar Create/Reset DB primeiro)
    Juice Shop http://$ip_only:3000/
    WebGoat    http://$ip_only:8080/WebGoat/

  Credenciais default DVWA:  admin / password
  Credenciais default DB:    dvwa / p@ssw0rd  (intencionalmente fracas)

  Próximos passos:
    1) Snapshot ANTES da primeira aula:
         (no host) VBoxManage snapshot victim-web take "vulneravel-fase-A"
    2) Após Semana 12, snapshot final:
         VBoxManage snapshot victim-web take "hardening-aplicado"
==============================================================================
EOF
}

main() {
    require_root
    install_stack
    IFS=',' read -ra apps_arr <<< "$APPS"
    for app in "${apps_arr[@]}"; do
        case "$app" in
            dvwa)      install_dvwa ;;
            juiceshop) install_juiceshop ;;
            webgoat)   install_webgoat ;;
            *)         warn "App desconhecido: $app" ;;
        esac
    done
    configure_apache
    [[ "$HARDENING" == "on" ]] && apply_hardening
    configure_firewall
    configure_network
    print_summary
}

main "$@"
