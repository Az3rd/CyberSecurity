# Curso de Pós-Graduação em Cybersecurity — Laboratório Prático

Pacote completo para um semestre de aulas práticas de cybersecurity baseadas em ataque e defesa, com ambiente reproduzível.

## Estrutura do pacote

```
curso/
├── README.md                          ← este arquivo
├── Vagrantfile                        ← orquestra as 3 VMs
├── docs/
│   └── 00_plano_de_curso.md           ← plano de 16 semanas, ementa completa
├── scripts/
│   ├── provision_attacker.sh          ← Kali Linux (Red Team)
│   ├── provision_victim_web.sh        ← Apache+DVWA+Juice Shop+WebGoat
│   └── provision_victim_srv.sh        ← Servidor SSH/FTP/SMB com 4 fases
└── labs/
    └── semana_09_sqli.md              ← modelo de aula completa (Sem.9)
```

## Como começar (instrutor)

```bash
# 1. Pré-requisitos no host: Vagrant 2.4+ e VirtualBox 7+
# 2. Subir o ambiente:
cd curso/
vagrant up

# 3. Verificar:
vagrant status
# Saída esperada:
#   kali        running
#   victim-web  running
#   victim-srv  running

# 4. Snapshots de baseline (executar APÓS provisionamento inicial):
vagrant snapshot save kali        baseline
vagrant snapshot save victim-web  baseline
vagrant snapshot save victim-srv  baseline
```

## Como evoluir o estado do servidor entre semanas

O `victim-srv` tem 4 fases cumulativas controladas por variável de ambiente:

| Fase        | Estado                                              | Usar nas semanas |
|-------------|-----------------------------------------------------|------------------|
| `baseline`  | Vulnerável (SSH+senha, FTP anônimo, sem fail2ban)   | 1–5              |
| `hardened`  | + chave SSH, fail2ban, pwquality, iptables          | 6                |
| `forensics` | + AIDE baseline, LMD com inotify                    | 7, 13–14         |
| `final`     | + port knocking (knockd)                            | 8, 16            |

```bash
# Promover fase:
PHASE=hardened  vagrant provision victim-srv
PHASE=forensics vagrant provision victim-srv
PHASE=final     vagrant provision victim-srv

# Voltar a estado vulnerável:
vagrant snapshot restore victim-srv baseline
```

Para `victim-web`, a chave é `HARDENING`:

```bash
HARDENING=off vagrant provision victim-web   # Fase A (Sem.9 começo, etc.)
HARDENING=on  vagrant provision victim-web   # Fase B (após cada SQLi/XSS/...)
```

## Mapeamento aula × fase

| Semana | Foco                          | victim-srv  | victim-web |
|--------|-------------------------------|-------------|------------|
| 1–2    | Recon                         | baseline    | off        |
| 3–4    | Modelagem ameaça              | baseline    | off        |
| 5      | Acesso inicial                | baseline    | off        |
| 6      | Senhas / hashcat              | baseline → hardened | off |
| 7      | Persistência / AIDE / LMD     | hardened → forensics | off |
| 8      | DoS + invisibilidade          | forensics → final  | off |
| 9      | SQLi                          | final       | off → on   |
| 10     | XSS / CSRF                    | final       | off → on   |
| 11     | AuthN / Sessão / IDOR         | final       | off → on   |
| 12     | Upload / API                  | final       | off → on   |
| 13     | SIEM (ELK/Wazuh)              | final       | on         |
| 14     | Resposta a incidentes         | reverter para baseline (ataque real simulado) |
| 15     | Supply chain / Cloud          | final       | on         |
| 16     | CTF final                     | mix definido pelo instrutor |

## Aviso legal

Este pacote inclui software intencionalmente vulnerável (DVWA, Juice Shop, WebGoat) e configurações deliberadamente fracas. **Nunca** exponha estas VMs a redes não-isoladas. O firewall padrão limita acesso a `192.168.56.0/24` (rede host-only do Vagrant).

Ataques contra sistemas que não estão neste laboratório, sem autorização escrita do proprietário, configuram crime previsto na Lei 12.737/2012 e no art. 154-A do Código Penal brasileiro.

## Bibliografia primária

| Sigla       | Referência |
|-------------|-----------|
| [PWEB]      | Moreno, D. *Pentest em Aplicações Web*. Novatec, 2017. |
| [LSS]       | Binnie, C. *Linux Server Security: Hack and Defend*. Wiley, 2016. |
| [FEBRABAN]  | DELOITTE/FEBRABAN. *Guia de Boas Práticas de Segurança da Informação*, 2026. |
| [IAEA-TC]   | IAEA. *Threat Characterization* (material de curso). |
| [IAEA-TSC]  | IAEA. *Threat Scenario Characterization*. |
| [IAEA-SL]   | IAEA. *Security Levels*. |
| [IAEA-AC]   | IAEA. *Applying the Concepts I/II/III*. |
| [IAEA-CAF]  | IAEA. *Cybersecurity Assessment Framework for Nuclear Power Plants*. |
| [IAEA-SCRM] | IAEA. *Cyber Supply Chain Risk Management*. |
| [PSI]       | Plano de Segurança da Informação (institucional, anexo). |

Todos os documentos estão na pasta de projetos do curso.
