#!/usr/bin/env bash
# =============================================================================
#  provision_victim_srv.sh
#  Provisiona o servidor de INFRAESTRUTURA para os labs de Módulo II
#  (Semanas 5-8) e exercícios de IR (Semana 14).
#  Alvo: Ubuntu 24.04 LTS limpo
#  Referências:
#    - Binnie, "Linux Server Security" — todo o livro
#    - DELOITTE/FEBRABAN — Monitoramento, Gestão de Identidades, PAM
# =============================================================================
#
#  COMO EXECUTAR
#  -------------
#    sudo bash provision_victim_srv.sh                       # estado vulnerável (Sem.5)
#    sudo bash provision_victim_srv.sh --phase hardened      # estado defendido (Sem.5 fim)
#    sudo bash provision_victim_srv.sh --phase forensics     # com AIDE+LMD (Sem.7)
#    sudo bash provision_victim_srv.sh --phase final         # tudo + port knocking
#
#  Cada fase é cumulativa: 'hardened' inclui o de 'baseline', 'forensics'
#  inclui 'hardened', 'final' inclui 'forensics'. Isto reflete a progressão
#  pedagógica do curso: a cada semana o aluno ATACA a fase atual, então
#  PROMOVE o servidor à próxima fase como defesa.
# =============================================================================

set -euo pipefail

# ---- Config --------------------------------------------------------------
VICTIM_IP="${VICTIM_IP:-192.168.56.30/24}"
LAB_INTERFACE="${LAB_INTERFACE:-enp0s8}"
LAB_NET="${LAB_NET:-192.168.56.0/24}"
ATTACKER_IP="${ATTACKER_IP:-192.168.56.10}"
PHASE="${PHASE:-baseline}"   # baseline | hardened | forensics | final
DRY_RUN="${DRY_RUN:-false}"

C_OK='\033[0;32m'; C_WARN='\033[0;33m'; C_ERR='\033[0;31m'; C_NC='\033[0m'
log()  { echo -e "${C_OK}[+]${C_NC} $*"; }
warn() { echo -e "${C_WARN}[!]${C_NC} $*"; }
err()  { echo -e "${C_ERR}[x]${C_NC} $*" >&2; }
run()  { if [[ "$DRY_RUN" == "true" ]]; then echo "  DRYRUN> $*"; else eval "$@"; fi; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --phase)   PHASE="$2"; shift 2 ;;
        --ip)      VICTIM_IP="$2"; shift 2 ;;
        --dry-run) DRY_RUN="true"; shift ;;
        -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
        *) err "Opção desconhecida: $1"; exit 1 ;;
    esac
done

require_root() { [[ $EUID -eq 0 ]] || { err "Execute como root"; exit 1; }; }

# =============================================================================
#  FASE 1 — BASELINE (vulnerável, estado Semana 5)
# =============================================================================
phase_baseline() {
    log "Fase BASELINE — servidor com serviços expostos e senhas fracas"
    run "DEBIAN_FRONTEND=noninteractive apt-get update -qq"
    run "DEBIAN_FRONTEND=noninteractive apt-get install -y \
        openssh-server vsftpd samba \
        nfs-kernel-server \
        rsyslog auditd"

    # Usuários intencionalmente fracos para o exercício de hashcat (Sem.6).
    # Por que estas senhas: três níveis de força para o aluno medir o tempo
    # de quebra com hashcat e justificar políticas no relatório.
    for u in alice:123456 bob:Password1 charlie:CorrectHorseBatteryStaple; do
        user="${u%:*}"; pass="${u#*:}"
        if ! id -u "$user" >/dev/null 2>&1; then
            run "useradd -m -s /bin/bash $user"
            run "echo '$user:$pass' | chpasswd"
        fi
    done

    # SSH em estado padrão — root login, password auth, sem rate limit.
    # (Em /etc/ssh/sshd_config — Ubuntu 24.04 já vem mais restrito; abrimos.)
    run "sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config"
    run "sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config"
    run "systemctl restart ssh"

    # FTP anônimo habilitado — exercício de descoberta com nmap NSE
    run "sed -i 's/^anonymous_enable=.*/anonymous_enable=YES/' /etc/vsftpd.conf"
    run "systemctl restart vsftpd"

    # Samba com share "publico"
    if ! grep -q '\[publico\]' /etc/samba/smb.conf; then
        cat >>/etc/samba/smb.conf <<'CONF'
[publico]
   path = /srv/publico
   browseable = yes
   writable = yes
   guest ok = yes
   read only = no
CONF
        run "mkdir -p /srv/publico && chmod 777 /srv/publico"
        run "systemctl restart smbd"
    fi
}

# =============================================================================
#  FASE 2 — HARDENED (controles aplicados, estado Semana 5 fim / Semana 6)
# =============================================================================
phase_hardened() {
    log "Fase HARDENED — aplicando controles básicos"
    # Por que estes controles: derivam diretamente de [LSS cap.1, cap.6] e do
    # módulo Gestão de Identidades de [FEBRABAN].

    # 1) SSH: chave em vez de senha + sem root + porta movida + rate-limit
    run "sed -i 's/^PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config"
    run "sed -i 's/^PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config"
    # Por que NÃO mover a porta 22: segurança por obscuridade não é controle
    # real. [LSS cap.1] usa port knocking, que é o controle real. Mantemos 22
    # mas adicionamos o knockd na fase final.

    # 2) PAM: política de senha forte (pwquality)
    # Por que estes valores: minlen=14 e 4 classes é o piso recomendado em
    # [FEBRABAN, módulo Gestão de Identidades] e CIS Benchmark Ubuntu 24.04.
    run "DEBIAN_FRONTEND=noninteractive apt-get install -y libpam-pwquality"
    cat >/etc/security/pwquality.conf <<'CONF'
# Política de senha — alinhada a CIS Ubuntu 24.04 e FEBRABAN
minlen = 14            # comprimento mínimo
minclass = 4           # classes obrigatórias: maiúscula, minúscula, dígito, símbolo
maxrepeat = 3          # mesmo char no máx 3x seguidas
maxsequence = 3        # sequências (abcd, 1234) no máx 3 chars
dictcheck = 1          # checa contra dicionário cracklib
usercheck = 1          # senha não pode conter o username
enforce_for_root = 1
CONF

    # 3) fail2ban: bloqueia força bruta SSH (alternativa ao port knocking).
    # Por que tanto fail2ban quanto knockd na final: defesa em profundidade
    # (defense-in-depth do [IAEA-AC]).
    run "DEBIAN_FRONTEND=noninteractive apt-get install -y fail2ban"
    cat >/etc/fail2ban/jail.d/sshd.local <<'CONF'
[sshd]
enabled = true
port = ssh
logpath = %(sshd_log)s
backend = systemd
maxretry = 5
findtime = 600
bantime = 3600
CONF

    # 4) FTP: desabilitar anônimo, mover para FTPS quando possível
    run "sed -i 's/^anonymous_enable=.*/anonymous_enable=NO/' /etc/vsftpd.conf"

    # 5) Iptables — logging de tudo que entra (forense + [LSS §6.4])
    # Por que log antes de drop: sem log não há análise pós-incidente.
    run "DEBIAN_FRONTEND=noninteractive apt-get install -y iptables-persistent"
    cat >/etc/iptables/rules.v4 <<EOF
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
# Loopback e conexões já estabelecidas
-A INPUT -i lo -j ACCEPT
-A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
# Permitir apenas a rede do laboratório
-A INPUT -s $LAB_NET -p tcp --dport 22 -m limit --limit 5/min --limit-burst 5 -j ACCEPT
-A INPUT -s $LAB_NET -p icmp --icmp-type echo-request -m limit --limit 2/sec -j ACCEPT
# Tudo mais é logado e descartado — para análise [LSS §6.4]
-A INPUT -m limit --limit 5/min -j LOG --log-prefix "FW-DROP: " --log-level 4
COMMIT
EOF
    run "iptables-restore < /etc/iptables/rules.v4"
    run "systemctl restart ssh fail2ban"
}

# =============================================================================
#  FASE 3 — FORENSICS (AIDE + LMD, estado Semana 7)
# =============================================================================
phase_forensics() {
    log "Fase FORENSICS — instalando AIDE e Linux Malware Detect"
    # AIDE: Advanced Intrusion Detection Environment — [LSS cap. 2]
    # Por que AIDE e não Tripwire: AIDE é open source, está nos repos, e é
    # exatamente o exemplo trabalhado em [LSS].
    run "DEBIAN_FRONTEND=noninteractive apt-get install -y aide"
    run "aideinit -y -f"
    run "mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db"

    # Cron diário para verificar integridade — [LSS §2.4]
    cat >/etc/cron.d/aide-check <<'CONF'
# Verificação diária às 02:00 — alerta no email do root
# Por que 02:00: baixo I/O esperado; não atrapalha backup noturno.
0 2 * * * root /usr/bin/aide --check 2>&1 | mail -E -s "AIDE report $(hostname)" root
CONF

    # Linux Malware Detect (LMD/maldet) — [LSS cap. 8]
    # Por que LMD: detecta web shells PHP comuns que aluno deixará no DVWA
    # durante Semana 7. Definições atualizadas via cron.
    if ! command -v maldet >/dev/null 2>&1; then
        run "DEBIAN_FRONTEND=noninteractive apt-get install -y inotify-tools"
        run "cd /tmp && wget -q https://www.rfxn.com/downloads/maldetect-current.tar.gz"
        run "cd /tmp && tar -xzf maldetect-current.tar.gz"
        run "cd /tmp/maldetect-* && ./install.sh"
        # Configurar para alertar em descobertas (sem auto-quarantine na fase
        # didática — quero que o aluno VEJA o malware antes de removerem).
        run "sed -i 's/^quar_hits=.*/quar_hits=\"0\"/' /usr/local/maldetect/conf.maldet"
        run "sed -i 's/^email_alert=.*/email_alert=\"1\"/' /usr/local/maldetect/conf.maldet"
        run "sed -i 's/^scan_clamscan=.*/scan_clamscan=\"1\"/' /usr/local/maldetect/conf.maldet"
    fi

    # Monitor inotify de /var/www e /tmp — diretórios alvo de webshell
    # Por que estes paths: [LSS §8.4] indica filesystem monitoring focado em
    # diretórios graváveis pelo serviço web (www-data).
    run "maldet --monitor /var/www,/tmp"
}

# =============================================================================
#  FASE 4 — FINAL (knockd + hardening máximo, estado Semana 8)
# =============================================================================
phase_final() {
    log "Fase FINAL — port knocking ('Invisibility Cloak' [LSS cap.1])"
    run "DEBIAN_FRONTEND=noninteractive apt-get install -y knockd"

    # Sequência de knock — diferente da do livro para evitar default conhecido
    # Por que mudar do default: scanners genéricos testam 7000,8000,9000.
    # Em produção real, gere sequência aleatória por host.
    cat >/etc/knockd.conf <<EOF
[options]
    UseSyslog
    interface = $LAB_INTERFACE

[openSSH]
    sequence    = 7113,8235,9457
    seq_timeout = 5
    command     = /sbin/iptables -I INPUT -s %IP% -p tcp --dport 22 -j ACCEPT
    tcpflags    = syn

[closeSSH]
    sequence    = 9457,8235,7113
    seq_timeout = 5
    command     = /sbin/iptables -D INPUT -s %IP% -p tcp --dport 22 -j ACCEPT
    tcpflags    = syn
EOF

    # Habilitar e iniciar knockd
    run "sed -i 's/^START_KNOCKD=.*/START_KNOCKD=1/' /etc/default/knockd"
    run "systemctl enable --now knockd"

    # Atualizar iptables: SSH não é mais aberto por padrão; só após knock.
    cat >/etc/iptables/rules.v4 <<EOF
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
# SSH NÃO está aberto — knockd insere regra dinamicamente.
# Esta é a "invisibility cloak" do [LSS cap. 1].
-A INPUT -s $LAB_NET -p icmp --icmp-type echo-request -m limit --limit 2/sec -j ACCEPT
-A INPUT -m limit --limit 5/min -j LOG --log-prefix "FW-DROP: " --log-level 4
COMMIT
EOF
    run "iptables-restore < /etc/iptables/rules.v4"
}

# ---- Rede ----------------------------------------------------------------
configure_network() {
    log "Configurando IP $VICTIM_IP em $LAB_INTERFACE"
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
  PROVISIONAMENTO VICTIM-SRV CONCLUÍDO — fase: $PHASE
==============================================================================
  IP:  $VICTIM_IP

  Estado dos serviços por fase:
    baseline   → SSH/FTP/SMB abertos, senhas fracas, sem fail2ban, sem AIDE
    hardened   → + chave SSH obrigatória, fail2ban, pwquality, iptables
    forensics  → + AIDE baseline, LMD com inotify em /var/www e /tmp
    final      → + knockd (SSH só abre após sequência 7113,8235,9457)

  Verificação rápida:
    ss -tlnp                     # serviços escutando
    iptables -L -n -v            # regras de firewall
    systemctl status fail2ban knockd auditd 2>/dev/null

  Snapshots recomendados:
    Após cada fase, salve:
      VBoxManage snapshot victim-srv take "$PHASE"

  Para o exercício de IR (Semana 14), o instrutor reverterá para 'baseline'
  e plantará indicadores antes da aula.
==============================================================================
EOF
}

main() {
    require_root
    log "Fase escolhida: $PHASE"

    phase_baseline                     # sempre executa

    case "$PHASE" in
        baseline)  : ;;                                        # nada além
        hardened)  phase_hardened ;;
        forensics) phase_hardened; phase_forensics ;;
        final)     phase_hardened; phase_forensics; phase_final ;;
        *) err "Fase inválida: $PHASE"; exit 1 ;;
    esac

    configure_network
    print_summary
}

main "$@"
