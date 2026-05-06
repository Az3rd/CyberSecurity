#!/usr/bin/env bash
# =============================================================================
#  provision_attacker.sh
#  Provisiona a estação do atacante (Red Team) para o curso de Cybersecurity.
#  Alvo: Kali Linux 2025.x (instalação base) OU Ubuntu 24.04 com kali-tools
#  Referências:
#    - Moreno, "Pentest em Aplicações Web", caps. 1-3 (preparação do ambiente)
#    - Binnie, "Linux Server Security", cap. 5 (Nping) e cap. 7 (Nmap NSE)
# =============================================================================
#
#  COMO EXECUTAR
#  -------------
#    sudo bash provision_attacker.sh                # instala tudo (default)
#    sudo bash provision_attacker.sh --module web   # só ferramentas web
#    sudo bash provision_attacker.sh --dry-run      # mostra o que faria
#
#  Por que script idempotente: rodar de novo NÃO deve quebrar o sistema. Em
#  laboratório descartável, alunos vão rodar isto várias vezes para reverter
#  estado depois de quebrar a própria VM. Toda função verifica antes de instalar.
# =============================================================================

set -euo pipefail   # falha em erro (-e), variável indefinida (-u), pipe (-o)

# ---- Configuração: pode ser sobrescrita por variáveis de ambiente ----------
# Por que como variáveis e não hardcoded: alunos com bandwidth limitado podem
# trocar repositórios para mirrors locais sem editar o script.
ATTACKER_IP="${ATTACKER_IP:-192.168.56.10/24}"
LAB_USER="${LAB_USER:-ctflab}"
LAB_INTERFACE="${LAB_INTERFACE:-enp0s8}"     # 2ª NIC, host-only
INSTALL_MODULE="${INSTALL_MODULE:-all}"      # all|recon|web|crack|persist|c2
DRY_RUN="${DRY_RUN:-false}"

# ---- Cores para output legível -------------------------------------------
# Por que cores: aluno consegue identificar rapidamente o que falhou em log
# longo. Sem cor, eles fingem que leram e seguem em frente.
C_OK='\033[0;32m'; C_WARN='\033[0;33m'; C_ERR='\033[0;31m'; C_NC='\033[0m'

log()  { echo -e "${C_OK}[+]${C_NC} $*"; }
warn() { echo -e "${C_WARN}[!]${C_NC} $*"; }
err()  { echo -e "${C_ERR}[x]${C_NC} $*" >&2; }

# ---- Parsing de argumentos -----------------------------------------------
while [[ $# -gt 0 ]]; do
    case "$1" in
        --module)  INSTALL_MODULE="$2"; shift 2 ;;
        --dry-run) DRY_RUN="true"; shift ;;
        --ip)      ATTACKER_IP="$2"; shift 2 ;;
        -h|--help)
            sed -n '2,30p' "$0"; exit 0 ;;
        *) err "Opção desconhecida: $1"; exit 1 ;;
    esac
done

run() {
    # Wrapper que respeita --dry-run. Por que: deixa o aluno ver o efeito
    # antes de executar como root, evitando o "rm -rf desliguei a internet".
    if [[ "$DRY_RUN" == "true" ]]; then
        echo "  DRYRUN> $*"
    else
        eval "$@"
    fi
}

# ---- Pré-checks ----------------------------------------------------------
require_root() {
    [[ $EUID -eq 0 ]] || { err "Execute como root: sudo bash $0"; exit 1; }
}

detect_distro() {
    # Por que detectar: o curso aceita Kali OU Ubuntu+kali-tools-everything.
    # Ubuntu é mais leve para alunos com hardware limitado.
    if [[ -f /etc/os-release ]]; then
        . /etc/os-release
        echo "${ID}"
    else
        echo "unknown"
    fi
}

# ---- MÓDULO: pacotes base ------------------------------------------------
install_base() {
    log "Instalando pacotes base (rede, dev, utilitários)"
    local pkgs=(
        # Por que cada um:
        build-essential       # compilar exploits do Exploit-DB que vêm em C
        git curl wget         # clonar/baixar PoCs e ferramentas do GitHub
        python3-pip python3-venv  # quase todo PoC moderno é Python
        net-tools             # netstat/ifconfig (legado mas ainda no [LSS])
        iproute2              # ip/ss (substitutos modernos)
        tcpdump tshark        # captura de pacotes [LSS cap. 6]
        whois dnsutils        # recon passivo [PWEB §3.1]
        jq                    # parsing de respostas JSON de APIs
        tmux                  # múltiplas sessões — Red Team cansa multitarefa
    )
    run "DEBIAN_FRONTEND=noninteractive apt-get update -qq"
    run "DEBIAN_FRONTEND=noninteractive apt-get install -y ${pkgs[*]}"
}

# ---- MÓDULO: reconhecimento ----------------------------------------------
install_recon() {
    log "Módulo RECON (Semana 1-2)"
    # Por que essas ferramentas: cobrem etapas 1 e 2 da metodologia de
    # 7 fases de [PWEB §5] — reconhecimento e scanning.
    local pkgs=(
        nmap                  # núcleo do scanning [LSS cap. 7]
        masscan               # scan rápido em /16+ (não substitui nmap)
        nikto                 # scanner de webserver legado mas didático
        dirb gobuster         # enumeração de diretórios web
        whatweb               # fingerprint de tecnologia web [PWEB §3]
        wafw00f               # detecção de WAF antes de atacar
        amass                 # subdomain enumeration (OWASP)
        theharvester          # OSINT de emails/hosts
        dnsrecon              # zone transfer e enum DNS
    )
    run "apt-get install -y ${pkgs[*]}"

    # Nmap NSE: garantir scripts atualizados ([LSS §7.6])
    run "nmap --script-updatedb 2>/dev/null || true"
}

# ---- MÓDULO: ataques web -------------------------------------------------
install_web() {
    log "Módulo WEB (Semanas 9-12)"
    local pkgs=(
        sqlmap                # SQLi automatizado (Semana 9)
        wpscan                # CMS scanner para WordPress
        ffuf                  # fuzzer rápido (substitui wfuzz no programa)
        zaproxy               # OWASP ZAP — proxy interceptador
        burpsuite             # Community Edition; comercial p/ produção
    )
    run "apt-get install -y ${pkgs[*]}" || warn "Alguns pacotes podem não existir no Ubuntu — instale Burp/ZAP manualmente em /opt"

    # Por que Python venv: poetry/pipx evitam sujar /usr/lib python do sistema
    # quando aluno instalar PoCs do GitHub.
    if ! id -u "$LAB_USER" >/dev/null 2>&1; then
        run "useradd -m -s /bin/bash $LAB_USER"
        run "echo '$LAB_USER ALL=(ALL) NOPASSWD:ALL' >/etc/sudoers.d/90-$LAB_USER"
    fi
    run "sudo -u $LAB_USER python3 -m venv /home/$LAB_USER/.venv-pentest"
    run "sudo -u $LAB_USER /home/$LAB_USER/.venv-pentest/bin/pip install --upgrade pip"
    run "sudo -u $LAB_USER /home/$LAB_USER/.venv-pentest/bin/pip install \
            requests pwntools impacket"
}

# ---- MÓDULO: quebra de senhas --------------------------------------------
install_crack() {
    log "Módulo CRACK (Semana 6)"
    # Por que estas: cobrem [LSS cap. 9] — Hashcat — e os usos práticos
    # de hydra/john no checklist de identidade [PWEB §11.1.2-3].
    local pkgs=(
        hashcat               # GPU-accelerated; modos em [LSS §9.3]
        john                  # John the Ripper — backup quando GPU não disponível
        hydra                 # bruteforce de serviço (SSH, HTTP, FTP)
        cewl                  # gera wordlist a partir do site alvo
        crunch                # gera wordlist por padrão (mask attack)
    )
    run "apt-get install -y ${pkgs[*]}"

    # Por que baixar rockyou.txt: é a wordlist canônica de [LSS §9].
    # Em Kali já vem comprimida; em Ubuntu, baixar.
    if [[ ! -f /usr/share/wordlists/rockyou.txt ]]; then
        run "mkdir -p /usr/share/wordlists"
        run "wget -q -O /tmp/rockyou.txt.tar.gz \
            https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt"
        # Atenção: link acima muda; mantenha mirror interno do laboratório.
        run "mv /tmp/rockyou.txt.tar.gz /usr/share/wordlists/rockyou.txt 2>/dev/null || true"
    fi
}

# ---- MÓDULO: persistência e pós-exploração -------------------------------
install_persist() {
    log "Módulo PERSIST/POST-EXPLOIT (Semana 7)"
    local pkgs=(
        netcat-openbsd        # canivete-suíço — [LSS cap. 3]
        socat                 # netcat em esteroides; pivoting
        proxychains4          # tunelar tráfego por SOCKS
        chisel                # tunneling moderno HTTP/SOCKS (Go)
    )
    run "apt-get install -y ${pkgs[*]}" || warn "chisel pode não estar no apt; baixe binário do GitHub"
}

# ---- MÓDULO: C2 / framework ofensivo -------------------------------------
install_c2() {
    log "Módulo C2 (Semana 14, exercício de IR)"
    # Por que Sliver e não Metasploit: Metasploit é assinatura conhecida em
    # qualquer EDR moderno; Sliver simula APT mais realista. MSF é instalado
    # também porque [PWEB] o usa.
    local pkgs=(
        metasploit-framework
    )
    run "apt-get install -y ${pkgs[*]}" || warn "Metasploit não disponível neste repo"
}

# ---- Configuração de rede ------------------------------------------------
configure_network() {
    log "Configurando interface $LAB_INTERFACE com IP $ATTACKER_IP"
    # Por que netplan + drop-in: Ubuntu 24.04 usa netplan; Kali usa
    # NetworkManager. Esta abordagem cobre ambos.
    if command -v netplan >/dev/null 2>&1; then
        cat >/etc/netplan/99-lab.yaml <<EOF
# Configuração de rede do laboratório do curso de cybersec
# Esta interface deve ser HOST-ONLY no hipervisor — NUNCA bridge ou NAT,
# senão ataques vazam para a rede real (e o aluno comete crime).
network:
  version: 2
  ethernets:
    $LAB_INTERFACE:
      dhcp4: false
      addresses: [$ATTACKER_IP]
EOF
        run "chmod 600 /etc/netplan/99-lab.yaml"
        run "netplan apply" || warn "netplan apply falhou — verifique manualmente"
    fi
}

# ---- Banner final --------------------------------------------------------
print_summary() {
    cat <<EOF

==============================================================================
  PROVISIONAMENTO ATACANTE CONCLUÍDO
==============================================================================
  IP do atacante:  $ATTACKER_IP
  Usuário criado:  $LAB_USER  (sudo NOPASSWD para fins de laboratório)
  Módulos:         $INSTALL_MODULE

  Próximos passos:
    1) Verifique conectividade com o alvo:
         ping -c2 192.168.56.20    # victim-web
         ping -c2 192.168.56.30    # victim-srv
    2) Faça snapshot da VM ANTES de cada exercício:
         (no host) VBoxManage snapshot kali-attacker take "limpa"
    3) Atualize NSE scripts antes da Semana 2:
         sudo nmap --script-updatedb

  AVISO LEGAL: Este ambiente é apenas para a rede 192.168.56.0/24 do
  laboratório. Uso fora dela viola a Lei 12.737/2012 (art. 154-A do CP).
==============================================================================
EOF
}

# =====================================================================
#  MAIN
# =====================================================================
main() {
    require_root
    log "Distro detectada: $(detect_distro)"
    log "Modo dry-run: $DRY_RUN | Módulo: $INSTALL_MODULE"

    install_base

    case "$INSTALL_MODULE" in
        all)
            install_recon
            install_web
            install_crack
            install_persist
            install_c2
            ;;
        recon)   install_recon ;;
        web)     install_web ;;
        crack)   install_crack ;;
        persist) install_persist ;;
        c2)      install_c2 ;;
        *) err "Módulo inválido: $INSTALL_MODULE"; exit 1 ;;
    esac

    configure_network
    print_summary
}

main "$@"
