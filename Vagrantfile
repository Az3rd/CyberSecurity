# =============================================================================
#  Vagrantfile — orquestra o laboratório completo do curso de Cybersecurity
# =============================================================================
#
#  -Por que Vagrant: alunos com Windows, macOS e Linux conseguem subir
#  exatamente o mesmo ambiente com:
#       vagrant up
#  e descartar quando estragarem com:
#       vagrant destroy -f && vagrant up
#
#  Pré-requisitos no host do aluno:
#    - VirtualBox >= 7.0  (ou libvirt no Linux)
#    - Vagrant >= 2.4
#    - 8 GB RAM disponíveis (4 GB para as 3 VMs ativas)
#    - 40 GB de disco
#
#  COMO EXECUTAR
#  -------------
#    vagrant up                       # sobe todas as VMs
#    vagrant up kali                  # só o atacante
#    vagrant ssh kali                 # entra no atacante
#    vagrant snapshot save victim-srv baseline   # snapshot
#    vagrant snapshot restore victim-srv baseline
#    vagrant destroy -f                # apaga tudo (cuidado)
# =============================================================================

Vagrant.configure("2") do |config|

  # ------------------------------------------------------------------------
  #  Configurações comuns a todas as VMs
  # ------------------------------------------------------------------------
  config.vm.box_check_update = false   # Por que: lab offline-friendly

  # Diretório de scripts compartilhado em /vagrant/scripts.
  # Por que: aluno edita no host com seu editor e roda na VM sem scp.
  config.vm.synced_folder "./scripts", "/vagrant/scripts"
  config.vm.synced_folder "./labs",    "/vagrant/labs"

  # ------------------------------------------------------------------------
  #  VM 1 — kali-attacker (Red Team)
  # ------------------------------------------------------------------------
  config.vm.define "kali" do |kali|
    kali.vm.box = "kalilinux/rolling"          # imagem oficial da Offensive Sec
    kali.vm.hostname = "kali-attacker"
    # Por que IP estático: scripts dependem de 192.168.56.10. DHCP quebraria.
    kali.vm.network "private_network", ip: "192.168.56.10"

    kali.vm.provider "virtualbox" do |vb|
      vb.name   = "kali-attacker"
      vb.memory = 2048
      vb.cpus   = 2
      # Por que paravirt-provider kvm: melhor desempenho em hosts Intel.
      vb.customize ["modifyvm", :id, "--paravirtprovider", "kvm"]
      # Por que rede do tipo nat+host-only: nat para apt update, host-only
      # para isolar tráfego de ataque do mundo real.
    end

    # Provisionamento: roda nosso script idempotente
    kali.vm.provision "shell",
      path: "scripts/provision_attacker.sh",
      privileged: true,
      env: {
        "ATTACKER_IP"    => "192.168.56.10/24",
        "LAB_INTERFACE"  => "eth1",            # Vagrant usa eth1 para 2ª NIC
        "LAB_USER"       => "ctflab",
        "INSTALL_MODULE" => ENV["INSTALL_MODULE"] || "all"
      }
  end

  # ------------------------------------------------------------------------
  #  VM 2 — victim-web (aplicações web vulneráveis)
  # ------------------------------------------------------------------------
  config.vm.define "victim-web" do |vw|
    vw.vm.box = "ubuntu/jammy64"             # 22.04 LTS — estável e suportada
    # Por que jammy e não noble: noble (24.04) ainda não tem caixa Vagrant
    # oficial estável em todos os providers; jammy roda os mesmos pacotes
    # com o ajuste de sources. Substituir quando ubuntu/noble64 maturar.
    vw.vm.hostname = "victim-web"
    vw.vm.network "private_network", ip: "192.168.56.20"

    vw.vm.provider "virtualbox" do |vb|
      vb.name   = "victim-web"
      vb.memory = 2048
      vb.cpus   = 2
    end

    vw.vm.provision "shell",
      path: "scripts/provision_victim_web.sh",
      privileged: true,
      env: {
        "VICTIM_IP"     => "192.168.56.20/24",
        "LAB_INTERFACE" => "eth1",
        "LAB_NET"       => "192.168.56.0/24",
        "APPS"          => "dvwa,juiceshop,webgoat",
        "HARDENING"     => ENV["HARDENING"] || "off"
      }
  end

  # ------------------------------------------------------------------------
  #  VM 3 — victim-srv (infraestrutura: SSH, FTP, SMB)
  # ------------------------------------------------------------------------
  config.vm.define "victim-srv" do |vs|
    vs.vm.box = "ubuntu/jammy64"
    vs.vm.hostname = "victim-srv"
    vs.vm.network "private_network", ip: "192.168.56.30"

    vs.vm.provider "virtualbox" do |vb|
      vb.name   = "victim-srv"
      vb.memory = 1024
      vb.cpus   = 1
    end

    vs.vm.provision "shell",
      path: "scripts/provision_victim_srv.sh",
      privileged: true,
      env: {
        "VICTIM_IP"     => "192.168.56.30/24",
        "LAB_INTERFACE" => "eth1",
        "LAB_NET"       => "192.168.56.0/24",
        "ATTACKER_IP"   => "192.168.56.10",
        # Por que default 'baseline': aluno começa atacando estado vulnerável,
        # promove para 'hardened' depois reprovisionando com:
        #   PHASE=hardened vagrant provision victim-srv
        "PHASE"         => ENV["PHASE"] || "baseline"
      }
  end
end
