"""Flux réseau d'ASK 2 (source unique de la page Ports : doc, schémas, interface).

Relevé dans le code (2026-12-25) :
  crates/ask-server/src/server.rs   écoute 127.0.0.1:8137 (0.0.0.0 avec --lan, jeton ASK_TOKEN obligatoire),
                                    ports de repli au double-clic 8080, 8200, 8888, 8090, 9137 puis port libre ;
  ask-core/src/ping.rs, win.rs      ICMP echo (Linux : socket ICMP « DGRAM » ; Windows : IcmpSendEcho) ;
  ask-core/src/trace.rs             traceroute Linux = UDP 33434+ à TTL croissant (réponses ICMP),
                                    Windows = ICMP ; « où ça bloque » Linux = TCP SYN vers le port testé ;
  ask-core/src/portcheck.rs         connexion TCP complète ;
  ask-core/src/net.rs               résolution par le résolveur du système (DNS 53) ;
  ask-core/src/snmp.rs              SNMP v2c UDP 161 (scan, switchs, boucle, cartographie) ;
  ask-core/src/netmap.rs            SSH 22 (client ssh / plink du système) ;
  ask-core/src/loopcheck.rs         diffusion UDP 255.255.255.255:50137 (port réglable) ;
  ask-core/src/dhcp.rs              écoute UDP 67, DHCPDISCOVER en diffusion vers 67 ;
  ask-core/src/discover.rs          LLDP/CDP en trames Ethernet brutes (Linux, NET_RAW), sans port IP ;
  ask-core/src/ad/*.rs              repadmin, dcdiag, nltest (RPC), cmdlets ActiveDirectory (ADWS 9389),
                                    Get-CimInstance -ComputerName (WinRM 5985), \\\\dc\\SYSVOL (SMB 445),
                                    Test-NetConnection 135/389/88/445/3268 ; cmdlets DHCP (RPC) ;
  ask-core/src/mail.rs              SMTP 25 par défaut, STARTTLS (587) ou TLS implicite (465) ;
  ask-core/src/download.rs, geoip.rs, oui.rs, update.rs
                                    HTTPS 443 : download.db-ip.com, www.wireshark.org, api.github.com,
                                    github.com, objects.githubusercontent.com, release-assets.githubusercontent.com ;
  ask-core/src/deploy.rs            ansible-playbook (flux définis par les playbooks du dossier deploy/) ;
  ask-core/src/share.rs             partage de connexion Windows (ICS / WinNAT : DHCP et DNS servis par Windows).
v1 (nettool) : mêmes ports (8137, 33434, 50137, 67, 161). Adresses : exemples RFC 5737 uniquement.
"""

L = lambda fr, en: {'fr': fr, 'en': en}  # noqa: E731
POSTE = L('Poste ASK', 'ASK workstation')
CIBLES = L('Cibles (hôtes, routeurs)', 'Targets (hosts, routers)')
SCHED = L('à la demande ou planifié (Synthèse)', 'on demand or scheduled (Summary)')

DONNEES = {
    'id': 'ask',
    'name': 'ASK',
    'intro': L(
        "ASK est un exécutable unique (Windows, Linux) dont l'interface web écoute par défaut sur 127.0.0.1:8137 : "
        "rien n'est joignable depuis le réseau tant que --lan n'est pas donné (et --lan exige un jeton ASK_TOKEN). "
        "Tous les autres flux sont des sondes que l'administrateur lance vers ses propres cibles (bornées par "
        "ASK_ALLOWED_NETS) et quelques téléchargements HTTPS optionnels.",
        "ASK is a single executable (Windows, Linux) whose web UI listens on 127.0.0.1:8137 by default: nothing is "
        "reachable from the network unless --lan is given (and --lan requires an ASK_TOKEN). Every other flow is a "
        "probe the administrator starts towards their own targets (restricted by ASK_ALLOWED_NETS) plus a few "
        "optional HTTPS downloads."),
    'flows': [
        {'id': 'ui-local', 'src': L('Navigateur (même poste)', 'Browser (same machine)'), 'dst': L('ASK 127.0.0.1', 'ASK 127.0.0.1'),
         'port': '8137', 'proto': 'TCP', 'dir': 'local', 'service': L('interface web + API (HTTP)', 'web UI + API (HTTP)'),
         'required': True, 'enc': L('non (boucle locale)', 'no (loopback)'),
         'default': L('8137 ; double-clic : repli 8080, 8200, 8888, 8090, 9137, puis port libre',
                      '8137; double-click: fallback 8080, 8200, 8888, 8090, 9137, then any free port'),
         'change': L('ask serve -p PORT ; service : Système › Service (port)', 'ask serve -p PORT; service: System › Service (port)')},
        {'id': 'ui-lan', 'src': L('Navigateur du réseau', 'Network browser'), 'dst': L('ASK 0.0.0.0', 'ASK 0.0.0.0'),
         'port': '8137', 'proto': 'TCP', 'dir': 'in', 'service': L('interface web (mode --lan, jeton requis)', 'web UI (--lan mode, token required)'),
         'required': False, 'enc': L('non (HTTP) : mettre un proxy TLS devant', 'no (HTTP): put a TLS proxy in front'),
         'default': L('coupé', 'off'), 'change': L('ask serve --lan -p PORT + ASK_TOKEN ; ASK_ALLOWED_HOSTS', 'ask serve --lan -p PORT + ASK_TOKEN; ASK_ALLOWED_HOSTS')},
        {'id': 'ui-proxy', 'src': L('Navigateur', 'Browser'), 'dst': L('Reverse proxy TLS', 'TLS reverse proxy'),
         'port': '443', 'proto': 'TCP', 'dir': 'in', 'service': L('interface web HTTPS (conteneur)', 'web UI over HTTPS (container)'),
         'required': False, 'enc': True, 'default': '443', 'change': L('configuration du proxy', 'proxy configuration')},
        {'id': 'ping', 'src': POSTE, 'dst': CIBLES, 'port': '—', 'proto': 'ICMP', 'dir': 'out',
         'service': L('ping, ping continu, ping en doublons (boucle)', 'ping, continuous ping, duplicate ping (loop)'),
         'required': False, 'enc': False, 'default': L('echo request / reply', 'echo request / reply'),
         'change': L('Linux sans root : sysctl net.ipv4.ping_group_range', 'Linux without root: sysctl net.ipv4.ping_group_range')},
        {'id': 'trace-udp', 'src': POSTE, 'dst': CIBLES, 'port': '33434-34433', 'proto': 'UDP', 'dir': 'out',
         'service': L('traceroute (Linux) ; retours ICMP « TTL dépassé » / « port injoignable »',
                      'traceroute (Linux); ICMP "time exceeded" / "port unreachable" replies'),
         'required': False, 'enc': False, 'default': L('33434 + n° de sonde', '33434 + probe number'), 'change': L('fixe', 'fixed')},
        {'id': 'trace-icmp', 'src': POSTE, 'dst': CIBLES, 'port': '—', 'proto': 'ICMP', 'dir': 'out',
         'service': L('traceroute (Windows, comme tracert) ; « où ça bloque » sous Windows', 'traceroute (Windows, like tracert); "where does it block" on Windows'),
         'required': False, 'enc': False, 'default': L('echo à TTL croissant', 'echo with increasing TTL'), 'change': L('fixe', 'fixed'),
         'hors_schema': False},
        {'id': 'blockcheck', 'src': POSTE, 'dst': CIBLES, 'port': '1-65535', 'proto': 'TCP', 'dir': 'out',
         'service': L('« où ça bloque » (Linux : SYN à TTL croissant)', '"where does it block" (Linux: SYN with increasing TTL)'),
         'required': False, 'enc': False, 'default': L('saisi', 'entered'), 'change': L('Réseau › Où ça bloque', 'Network › Where does it block')},
        {'id': 'port', 'src': POSTE, 'dst': CIBLES, 'port': '1-65535', 'proto': 'TCP', 'dir': 'out',
         'service': L('test de port (connexion complète) ; contrôle planifié s_port_port', 'port test (full connect); scheduled check s_port_port'),
         'required': False, 'enc': False, 'default': L('saisi', 'entered'), 'change': L('Réseau › Port ; Synthèse', 'Network › Port; Summary')},
        {'id': 'dns', 'src': POSTE, 'dst': L('Serveurs DNS du poste', "Workstation's DNS servers"), 'port': '53', 'proto': 'TCP+UDP', 'dir': 'out',
         'service': L('résolution A/AAAA/PTR (résolveur du système ; TCP si réponse tronquée)', 'A/AAAA/PTR resolution (system resolver; TCP when truncated)'),
         'required': False, 'enc': False, 'default': '53', 'change': L('DNS de la carte réseau', 'network adapter DNS')},
        {'id': 'snmp', 'src': POSTE, 'dst': L('Switchs, routeurs', 'Switches, routers'), 'port': '161', 'proto': 'UDP', 'dir': 'out',
         'service': L('SNMP v2c : scan, port d\'une MAC, santé, STP, boucle, cartographie', 'SNMP v2c: scan, MAC port, health, STP, loop, map'),
         'required': False, 'enc': L('non (communauté en clair)', 'no (cleartext community)'), 'default': '161', 'change': L('fixe', 'fixed')},
        {'id': 'ssh', 'src': POSTE, 'dst': L('Switchs, routeurs', 'Switches, routers'), 'port': '22', 'proto': 'TCP', 'dir': 'out',
         'service': L('cartographie LLDP/CDP par SSH (ssh / plink du système)', 'LLDP/CDP map over SSH (system ssh / plink)'),
         'required': False, 'enc': True, 'default': '22', 'change': L('fixe (port standard)', 'fixed (standard port)')},
        {'id': 'loop', 'src': POSTE, 'dst': L('Segment local (diffusion)', 'Local segment (broadcast)'), 'port': '50137', 'proto': 'UDP', 'dir': 'out',
         'service': L('sonde de boucle : diffusion 255.255.255.255, écoute du même port', 'loop probe: broadcast 255.255.255.255, listens on the same port'),
         'required': False, 'enc': False, 'default': '50137', 'change': L('Commutation › Boucle (port)', 'Switching › Loop (port)')},
        {'id': 'dhcp-out', 'src': POSTE, 'dst': L('Segment local (diffusion)', 'Local segment (broadcast)'), 'port': '67', 'proto': 'UDP', 'dir': 'out',
         'service': L('détection DHCP : DHCPDISCOVER (giaddr = poste)', 'DHCP detection: DHCPDISCOVER (giaddr = workstation)'),
         'required': False, 'enc': False, 'default': '67', 'change': L('fixe ; droits administrateur', 'fixed; administrator rights')},
        {'id': 'dhcp-in', 'src': L('Serveurs DHCP', 'DHCP servers'), 'dst': POSTE, 'port': '67', 'proto': 'UDP', 'dir': 'in',
         'service': L('DHCPOFFER renvoyés en unicast vers le poste', 'DHCPOFFER sent back as unicast to the workstation'),
         'required': False, 'enc': False, 'default': '67', 'change': L('fixe', 'fixed')},
        {'id': 'lldp', 'src': L('Switch d\'accès', 'Access switch'), 'dst': POSTE, 'port': '—', 'proto': '—', 'dir': 'in',
         'service': L('LLDP / CDP (trames Ethernet, niveau 2 : aucun port IP ; Linux, NET_RAW)',
                      'LLDP / CDP (Ethernet frames, layer 2: no IP port; Linux, NET_RAW)'),
         'required': False, 'enc': False, 'default': L('écoute passive', 'passive listening'), 'change': L('Découverte › Interface', 'Discovery › Interface')},
        {'id': 'ad-rpc', 'src': L('Poste ASK (DC ou RSAT)', 'ASK workstation (DC or RSAT)'), 'dst': L('Contrôleurs de domaine', 'Domain controllers'),
         'port': '135, 49152-65535', 'proto': 'TCP', 'dir': 'out',
         'service': L('RPC : repadmin, dcdiag, nltest, cmdlets DHCP', 'RPC: repadmin, dcdiag, nltest, DHCP cmdlets'),
         'required': L('pour les pages AD', 'for the AD pages'), 'enc': L('authentifié Kerberos, chiffrement RPC selon la commande', 'Kerberos-authenticated, RPC encryption depends on the command'),
         'default': L('135 + plage dynamique Windows', '135 + Windows dynamic range'), 'change': L('côté Windows (netsh int ipv4 set dynamicport)', 'Windows side (netsh int ipv4 set dynamicport)')},
        {'id': 'ad-adws', 'src': L('Poste ASK (DC ou RSAT)', 'ASK workstation (DC or RSAT)'), 'dst': L('Contrôleurs de domaine', 'Domain controllers'),
         'port': '9389', 'proto': 'TCP', 'dir': 'out', 'service': L('ADWS : Get-ADDomainController, Get-ADObject (objets non répliqués)', 'ADWS: Get-ADDomainController, Get-ADObject (unreplicated objects)'),
         'required': L('pour les pages AD', 'for the AD pages'), 'enc': True, 'default': '9389', 'change': L('fixe', 'fixed')},
        {'id': 'ad-winrm', 'src': L('Poste ASK (DC ou RSAT)', 'ASK workstation (DC or RSAT)'), 'dst': L('Contrôleurs de domaine', 'Domain controllers'),
         'port': '5985', 'proto': 'TCP', 'dir': 'out', 'service': L('WinRM (Get-CimInstance) : DNS, heure, journaux, disque, DFSR du diagnostic', 'WinRM (Get-CimInstance): diagnostic DNS, time, logs, disk, DFSR'),
         'required': L('pour le diagnostic AD', 'for the AD diagnostic'), 'enc': L('oui (Kerberos)', 'yes (Kerberos)'), 'default': '5985', 'change': L('fixe', 'fixed')},
        {'id': 'ad-smb', 'src': L('Poste ASK (DC ou RSAT)', 'ASK workstation (DC or RSAT)'), 'dst': L('Contrôleurs de domaine', 'Domain controllers'),
         'port': '445', 'proto': 'TCP', 'dir': 'out', 'service': L('SMB : ACL de \\\\DC\\SYSVOL ; contrôle de port', 'SMB: \\\\DC\\SYSVOL ACL; port check'),
         'required': L('pour le diagnostic AD', 'for the AD diagnostic'), 'enc': L('selon la signature / le chiffrement SMB', 'depends on SMB signing / encryption'), 'default': '445', 'change': L('fixe', 'fixed')},
        {'id': 'ad-ports', 'src': L('Poste ASK (DC ou RSAT)', 'ASK workstation (DC or RSAT)'), 'dst': L('Contrôleurs de domaine', 'Domain controllers'),
         'port': '389, 88, 3268', 'proto': 'TCP', 'dir': 'out', 'service': L('contrôle « ports » du diagnostic (Test-NetConnection) : LDAP, Kerberos, GC', 'diagnostic "ports" check (Test-NetConnection): LDAP, Kerberos, GC'),
         'required': False, 'enc': L('connexion seulement (aucune donnée)', 'connect only (no data)'), 'default': L('liste fixe 135, 389, 88, 445, 3268', 'fixed list 135, 389, 88, 445, 3268'), 'change': L('fixe', 'fixed')},
        {'id': 'smtp', 'src': POSTE, 'dst': L('Relais SMTP', 'SMTP relay'), 'port': '25 / 587 / 465', 'proto': 'TCP', 'dir': 'out',
         'service': L('email de synthèse et d\'alerte', 'summary and alert email'), 'required': False,
         'enc': L('ssl=1 : STARTTLS (587) ou TLS (465) ; ssl=0 : clair', 'ssl=1: STARTTLS (587) or TLS (465); ssl=0: cleartext'),
         'default': '25', 'change': L('Système › Général (smtp, smtp_port, ssl)', 'System › General (smtp, smtp_port, ssl)')},
        {'id': 'github', 'src': POSTE, 'dst': 'api.github.com', 'port': '443', 'proto': 'TCP', 'dir': 'out',
         'service': L('recherche de mise à jour : dernière release du dépôt (aucune donnée envoyée)', 'update check: latest release of the repository (no data sent)'),
         'required': False, 'enc': True,
         'default': L('seulement sur accord (question au 1er lancement : toutes les 24 h) ou bouton « Rechercher maintenant »', 'only with consent (asked on first start: every 24 h) or the "Check now" button'),
         'change': L('Système › Mise à jour (recherche automatique) ; update_repo= vide dans le fichier de configuration = aucun appel', 'System › Update (automatic check); empty update_repo= in the configuration file = no call')},
        {'id': 'github-dl', 'src': POSTE, 'dst': 'github.com, objects.githubusercontent.com, release-assets.githubusercontent.com', 'port': '443', 'proto': 'TCP', 'dir': 'out',
         'service': L('téléchargement de la nouvelle version et de SHA256SUMS (redirections limitées à ces hôtes)', 'download of the new version and SHA256SUMS (redirects limited to these hosts)'),
         'required': False, 'enc': True, 'default': L('seulement au clic sur « Télécharger et installer »', 'only on a click on "Download and install"'),
         'change': L('Système › Mise à jour', 'System › Update')},
        {'id': 'bases', 'src': POSTE, 'dst': 'download.db-ip.com, www.wireshark.org', 'port': '443', 'proto': 'TCP', 'dir': 'out',
         'service': L('bases hors ligne GeoIP/ASN (DB-IP Lite) et constructeurs MAC (manuf)', 'offline GeoIP/ASN (DB-IP Lite) and MAC vendor (manuf) databases'),
         'required': False, 'enc': True, 'default': L('à la demande ; mensuel si geoip_auto / oui_auto', 'on demand; monthly if geoip_auto / oui_auto'),
         'change': L('Système › Bases', 'System › Databases')},
        {'id': 'deploy', 'src': POSTE, 'dst': L('Hyperviseurs (ESXi, vCenter, Proxmox, Hyper-V)', 'Hypervisors (ESXi, vCenter, Proxmox, Hyper-V)'),
         'port': '*', 'proto': 'TCP', 'dir': 'out',
         'service': L('déploiement par ansible-playbook (dossier deploy/ fourni à part)', 'deployment with ansible-playbook (deploy/ folder shipped separately)'),
         'required': False, 'enc': L('selon le playbook', 'per playbook'), 'default': L('ports définis par les playbooks', 'ports set by the playbooks'), 'change': L('playbooks du dossier deploy/', 'deploy/ folder playbooks')},
        {'id': 'ics-dhcp', 'src': L('Clients du réseau partagé', 'Shared network clients'), 'dst': L('Poste ASK (ICS Windows)', 'ASK workstation (Windows ICS)'),
         'port': '67', 'proto': 'UDP', 'dir': 'in', 'service': L('DHCP servi par Windows (partage automatique)', 'DHCP served by Windows (automatic sharing)'),
         'required': False, 'enc': False, 'default': '67', 'change': L('Découverte › Partage (mode)', 'Discovery › Sharing (mode)')},
        {'id': 'ics-dns', 'src': L('Clients du réseau partagé', 'Shared network clients'), 'dst': L('Poste ASK (ICS Windows)', 'ASK workstation (Windows ICS)'),
         'port': '53', 'proto': 'UDP', 'dir': 'in', 'service': L('relais DNS de Windows (partage automatique)', 'Windows DNS proxy (automatic sharing)'),
         'required': False, 'enc': False, 'default': '53', 'change': L('Découverte › Partage (mode)', 'Discovery › Sharing (mode)')},
        {'id': 'ics-nat', 'src': L('Clients du réseau partagé', 'Shared network clients'), 'dst': 'Internet', 'port': '1-65535',
         'proto': 'TCP+UDP', 'dir': 'out', 'service': L('trafic traduit (NAT ICS ou WinNAT) par la carte WAN', 'traffic translated (ICS NAT or WinNAT) through the WAN adapter'),
         'required': False, 'enc': L('celui des clients', "the clients' own"), 'default': '—', 'change': L('Découverte › Partage', 'Discovery › Sharing')},
    ],
    'notes': [
        L("Sans --lan, ASK n'écoute que sur 127.0.0.1 : aucune règle entrante n'est nécessaire. Avec --lan, le serveur refuse "
          "de démarrer sans ASK_TOKEN ; ASK_ALLOWED_HOSTS filtre l'en-tête Host.",
          "Without --lan, ASK only listens on 127.0.0.1: no inbound rule is needed. With --lan, the server refuses to "
          "start without ASK_TOKEN; ASK_ALLOWED_HOSTS filters the Host header."),
        L("ASK_ALLOWED_NETS (CIDR séparés par des virgules) borne toutes les sondes (ping, traceroute, port, SNMP, SSH) ; "
          "vide = aucune restriction (poste d'administration).",
          "ASK_ALLOWED_NETS (comma-separated CIDRs) restricts every probe (ping, traceroute, port, SNMP, SSH); "
          "empty = no restriction (admin workstation)."),
        L("Les pages Active Directory lancent les outils Windows (repadmin, dcdiag, nltest, module ActiveDirectory) depuis un "
          "DC ou un poste RSAT : les flux AD sont ceux de ces outils.",
          "The Active Directory pages run the Windows tools (repadmin, dcdiag, nltest, ActiveDirectory module) from a DC "
          "or an RSAT workstation: the AD flows are those of these tools."),
        L("Le partage de connexion (Windows) configure ICS ou WinNAT : DHCP, DNS et NAT sont alors servis par Windows, pas par ASK.",
          "Connection sharing (Windows) configures ICS or WinNAT: DHCP, DNS and NAT are then served by Windows, not by ASK."),
        L("En conteneur : ping sans privilège = sysctl net.ipv4.ping_group_range sur l'hôte ; l'écoute LLDP/CDP exige NET_RAW ; "
          "la détection DHCP exige le port 67 (privilégié).",
          "In a container: unprivileged ping = sysctl net.ipv4.ping_group_range on the host; LLDP/CDP listening needs "
          "NET_RAW; DHCP detection needs port 67 (privileged)."),
        L("La version 1 (nettool) utilise les mêmes ports (8137, 33434, 50137, 67, 161).",
          "Version 1 (nettool) uses the same ports (8137, 33434, 50137, 67, 161)."),
    ],
    'deployments': [
        {'id': 'poste', 'title': L("Poste d'administration (Windows ou Linux), réseau et switchs",
                                   'Admin workstation (Windows or Linux), network and switches'),
         'desc': L('Usage courant : double-clic, interface sur 127.0.0.1:8137, sondes vers les cibles.',
                   'Typical use: double-click, UI on 127.0.0.1:8137, probes towards the targets.'),
         'nodes': [
             {'id': 'nav', 'col': 0, 'row': 0, 'rows': 2, 'label': L('Navigateur', 'Browser'), 'sub': [L('même poste', 'same machine')]},
             {'id': 'dhcpsrv', 'col': 0, 'row': 12, 'rows': 2, 'label': L('Serveurs DHCP', 'DHCP servers'), 'sub': ['192.0.2.1']},
             {'id': 'acces', 'col': 0, 'row': 15, 'rows': 2, 'label': L("Switch d'accès", 'Access switch'), 'sub': [L('LLDP / CDP', 'LLDP / CDP')]},
             {'id': 'ask', 'col': 1, 'row': 0, 'rows': 18, 'label': L('ASK (poste 192.0.2.50)', 'ASK (workstation 192.0.2.50)'),
              'sub': [L('écoute 127.0.0.1:8137/TCP', 'listens 127.0.0.1:8137/TCP'), 'Windows / Linux',
                      L('ASK_ALLOWED_NETS borne les sondes', 'ASK_ALLOWED_NETS bounds probes')]},
             {'id': 'cibles', 'col': 2, 'row': 0, 'rows': 5, 'label': CIBLES, 'sub': ['198.51.100.0/24']},
             {'id': 'dnssrv', 'col': 2, 'row': 5, 'rows': 2, 'label': L('Serveur DNS', 'DNS server'), 'sub': ['192.0.2.53']},
             {'id': 'switch', 'col': 2, 'row': 7, 'rows': 3, 'label': L('Switchs, routeurs', 'Switches, routers'), 'sub': ['192.0.2.2-9']},
             {'id': 'diff', 'col': 2, 'row': 10, 'rows': 3, 'label': L('Segment local', 'Local segment'), 'sub': [L('diffusion 255.255.255.255', 'broadcast 255.255.255.255')]},
             {'id': 'smtp', 'col': 2, 'row': 13, 'rows': 2, 'label': L('Relais SMTP', 'SMTP relay'), 'sub': []},
             {'id': 'inet', 'col': 2, 'row': 15, 'rows': 3, 'label': 'Internet', 'sub': ['GitHub, db-ip, wireshark']},
         ],
         'links': [
             {'from': 'nav', 'to': 'ask', 'port': '8137', 'proto': 'tcp', 'label': 'HTTP', 'flow': 'ui-local'},
             {'from': 'dhcpsrv', 'to': 'ask', 'port': '67', 'proto': 'udp', 'label': 'DHCPOFFER', 'flow': 'dhcp-in'},
             {'from': 'acces', 'to': 'ask', 'proto': 'autre', 'autre': 'L2', 'label': 'LLDP / CDP', 'flow': 'lldp'},
             {'from': 'ask', 'to': 'cibles', 'proto': 'autre', 'autre': 'ICMP', 'label': 'ping', 'flow': 'ping'},
             {'from': 'ask', 'to': 'cibles', 'port': '33434-34433', 'proto': 'udp', 'label': 'traceroute', 'flow': 'trace-udp'},
             {'from': 'ask', 'to': 'cibles', 'port': '1-65535', 'proto': 'tcp', 'label': L('test, où ça bloque', 'test, block check'), 'flow': 'port'},
             {'from': 'ask', 'to': 'dnssrv', 'port': '53', 'proto': 'tcp+udp', 'label': 'DNS', 'flow': 'dns'},
             {'from': 'ask', 'to': 'switch', 'port': '161', 'proto': 'udp', 'label': 'SNMP v2c', 'flow': 'snmp'},
             {'from': 'ask', 'to': 'switch', 'port': '22', 'proto': 'tcp', 'label': 'SSH', 'flow': 'ssh'},
             {'from': 'ask', 'to': 'diff', 'port': '50137', 'proto': 'udp', 'label': L('sonde de boucle', 'loop probe'), 'flow': 'loop'},
             {'from': 'ask', 'to': 'diff', 'port': '67', 'proto': 'udp', 'label': 'DHCPDISCOVER', 'flow': 'dhcp-out'},
             {'from': 'ask', 'to': 'smtp', 'port': '25/587/465', 'proto': 'tcp', 'label': 'SMTP', 'flow': 'smtp'},
             {'from': 'ask', 'to': 'inet', 'port': '443', 'proto': 'tcp', 'label': L('mise à jour', 'update check'), 'flow': 'github'},
             {'from': 'ask', 'to': 'inet', 'port': '443', 'proto': 'tcp', 'label': L('téléchargement MAJ', 'update download'), 'flow': 'github-dl'},
             {'from': 'ask', 'to': 'inet', 'port': '443', 'proto': 'tcp', 'label': L('bases GeoIP, MAC', 'GeoIP, MAC databases'), 'flow': 'bases'},
         ]},
        {'id': 'ad', 'title': L('Pages Active Directory : ASK sur un DC ou un poste RSAT', 'Active Directory pages: ASK on a DC or an RSAT workstation'),
         'desc': L('Les flux sont ceux des outils Windows lancés par ASK (repadmin, dcdiag, nltest, PowerShell).',
                   'The flows are those of the Windows tools ASK runs (repadmin, dcdiag, nltest, PowerShell).'),
         'nodes': [
             {'id': 'nav', 'col': 0, 'row': 0, 'rows': 2, 'label': L('Navigateur', 'Browser'), 'sub': [L('même poste', 'same machine')]},
             {'id': 'ask', 'col': 1, 'row': 0, 'rows': 7, 'label': L('ASK sur DC ou RSAT', 'ASK on DC or RSAT'),
              'sub': ['192.0.2.10', L('127.0.0.1:8137/TCP', '127.0.0.1:8137/TCP')]},
             {'id': 'dc', 'col': 2, 'row': 0, 'rows': 7, 'label': L('Autres contrôleurs de domaine', 'Other domain controllers'),
              'sub': ['192.0.2.11, 192.0.2.12', L('serveurs DHCP du domaine', 'domain DHCP servers')]},
         ],
         'links': [
             {'from': 'nav', 'to': 'ask', 'port': '8137', 'proto': 'tcp', 'label': 'HTTP', 'flow': 'ui-local'},
             {'from': 'ask', 'to': 'dc', 'port': '135', 'proto': 'tcp', 'label': L('RPC (+ 49152-65535)', 'RPC (+ 49152-65535)'), 'flow': 'ad-rpc'},
             {'from': 'ask', 'to': 'dc', 'port': '9389', 'proto': 'tcp', 'label': 'ADWS', 'flow': 'ad-adws'},
             {'from': 'ask', 'to': 'dc', 'port': '5985', 'proto': 'tcp', 'label': 'WinRM (CIM)', 'flow': 'ad-winrm'},
             {'from': 'ask', 'to': 'dc', 'port': '445', 'proto': 'tcp', 'label': 'SMB (SYSVOL)', 'flow': 'ad-smb'},
             {'from': 'ask', 'to': 'dc', 'port': '389, 88, 3268', 'proto': 'tcp', 'label': L('test de ports', 'port test'), 'flow': 'ad-ports'},
         ]},
        {'id': 'lan', 'title': L('Mode réseau (--lan) ou conteneur derrière un reverse proxy TLS', 'Network mode (--lan) or container behind a TLS reverse proxy'),
         'desc': L('Jeton ASK_TOKEN obligatoire, ASK_ALLOWED_HOSTS et ASK_ALLOWED_NETS conseillés.',
                   'ASK_TOKEN required, ASK_ALLOWED_HOSTS and ASK_ALLOWED_NETS recommended.'),
         'nodes': [
             {'id': 'nav', 'col': 0, 'row': 0, 'rows': 2, 'label': L('Navigateur', 'Browser'), 'sub': [L('administrateur', 'administrator')]},
             {'id': 'navlan', 'col': 0, 'row': 3, 'rows': 2, 'label': L('Navigateur du LAN', 'LAN browser'), 'sub': [L('sans proxy', 'no proxy')]},
             {'id': 'proxy', 'col': 1, 'row': 0, 'rows': 2, 'label': L('Reverse proxy TLS', 'TLS reverse proxy'), 'sub': ['198.51.100.10']},
             {'id': 'ask', 'col': 2, 'row': 0, 'rows': 6, 'label': L('ASK serve --lan', 'ASK serve --lan'),
              'sub': [L('écoute 0.0.0.0:8137/TCP', 'listens 0.0.0.0:8137/TCP'), L('jeton ASK_TOKEN', 'ASK_TOKEN token'), '198.51.100.20']},
             {'id': 'cibles', 'col': 3, 'row': 0, 'rows': 6, 'label': L('Cibles autorisées', 'Allowed targets'),
              'sub': ['ASK_ALLOWED_NETS', L('mêmes flux que le poste', 'same flows as the workstation')]},
         ],
         'links': [
             {'from': 'nav', 'to': 'proxy', 'port': '443', 'proto': 'tcp', 'label': 'HTTPS', 'flow': 'ui-proxy'},
             {'from': 'proxy', 'to': 'ask', 'port': '8137', 'proto': 'tcp', 'label': 'HTTP', 'flow': 'ui-lan'},
             {'from': 'navlan', 'to': 'ask', 'port': '8137', 'proto': 'tcp', 'label': L('HTTP + jeton', 'HTTP + token'), 'flow': 'ui-lan'},
             {'from': 'ask', 'to': 'cibles', 'proto': 'autre', 'autre': 'ICMP', 'label': 'ping, tracert', 'flow': 'trace-icmp'},
             {'from': 'ask', 'to': 'cibles', 'port': '161', 'proto': 'udp', 'label': 'SNMP', 'flow': 'snmp'},
             {'from': 'ask', 'to': 'cibles', 'port': '1-65535', 'proto': 'tcp', 'label': L('test, SSH 22', 'test, SSH 22'), 'flow': 'blockcheck'},
         ]},
        {'id': 'partage', 'title': L('Partage de connexion (Windows) et déploiement', 'Connection sharing (Windows) and deployment'),
         'desc': L("Le poste redistribue sa carte WAN vers la carte Ethernet ; Windows sert DHCP, DNS et NAT.",
                   'The workstation shares its WAN adapter with the Ethernet adapter; Windows serves DHCP, DNS and NAT.'),
         'nodes': [
             {'id': 'clients', 'col': 0, 'row': 0, 'rows': 5, 'label': L('Clients du réseau partagé', 'Shared network clients'),
              'sub': ['192.168.137.0/24 (ICS)', L('ou plage manuelle', 'or manual range')]},
             {'id': 'ask', 'col': 1, 'row': 0, 'rows': 7, 'label': L('Poste ASK (Windows)', 'ASK workstation (Windows)'),
              'sub': [L('ICS ou WinNAT', 'ICS or WinNAT'), L('carte LAN + carte WAN', 'LAN + WAN adapters')]},
             {'id': 'inet', 'col': 2, 'row': 0, 'rows': 3, 'label': 'Internet', 'sub': [L('par la carte WAN', 'through the WAN adapter')]},
             {'id': 'hv', 'col': 2, 'row': 4, 'rows': 3, 'label': L('Hyperviseurs', 'Hypervisors'), 'sub': ['ESXi, vCenter, Proxmox, Hyper-V']},
         ],
         'links': [
             {'from': 'clients', 'to': 'ask', 'port': '67', 'proto': 'udp', 'label': 'DHCP', 'flow': 'ics-dhcp'},
             {'from': 'clients', 'to': 'ask', 'port': '53', 'proto': 'udp', 'label': 'DNS', 'flow': 'ics-dns'},
             {'from': 'ask', 'to': 'inet', 'port': '1-65535', 'proto': 'tcp+udp', 'label': 'NAT', 'flow': 'ics-nat'},
             {'from': 'ask', 'to': 'hv', 'port': '*', 'proto': 'tcp', 'label': L('Ansible, ports du playbook', 'Ansible, playbook ports'), 'flow': 'deploy'},
         ]},
    ],
    'firewall': [
        {'title': L('Windows (PowerShell administrateur) : mode --lan et sondes', 'Windows (administrator PowerShell): --lan mode and probes'), 'lang': 'powershell',
         'code': L(
             "# Interface en mode --lan, depuis le réseau d'administration seulement\n"
             "New-NetFirewallRule -DisplayName 'ASK 8137' -Direction Inbound -Protocol TCP -LocalPort 8137 -RemoteAddress 192.0.2.0/24 -Action Allow\n"
             "# Détection DHCP : réponses DHCPOFFER vers le port 67 du poste\n"
             "New-NetFirewallRule -DisplayName 'ASK DHCP 67' -Direction Inbound -Protocol UDP -LocalPort 67 -Action Allow\n"
             "# Sonde de boucle : retour de la diffusion sur 50137\n"
             "New-NetFirewallRule -DisplayName 'ASK boucle 50137' -Direction Inbound -Protocol UDP -LocalPort 50137 -RemoteAddress LocalSubnet -Action Allow\n"
             "# Traceroute / ping : réponses ICMP (TTL dépassé, injoignable, echo reply)\n"
             "New-NetFirewallRule -DisplayName 'ASK ICMP' -Direction Inbound -Protocol ICMPv4 -IcmpType 0,3,11 -Action Allow\n",
             "# UI in --lan mode, from the admin network only\n"
             "New-NetFirewallRule -DisplayName 'ASK 8137' -Direction Inbound -Protocol TCP -LocalPort 8137 -RemoteAddress 192.0.2.0/24 -Action Allow\n"
             "# DHCP detection: DHCPOFFER replies to the workstation's port 67\n"
             "New-NetFirewallRule -DisplayName 'ASK DHCP 67' -Direction Inbound -Protocol UDP -LocalPort 67 -Action Allow\n"
             "# Loop probe: broadcast coming back on 50137\n"
             "New-NetFirewallRule -DisplayName 'ASK loop 50137' -Direction Inbound -Protocol UDP -LocalPort 50137 -RemoteAddress LocalSubnet -Action Allow\n"
             "# Traceroute / ping: ICMP replies (time exceeded, unreachable, echo reply)\n"
             "New-NetFirewallRule -DisplayName 'ASK ICMP' -Direction Inbound -Protocol ICMPv4 -IcmpType 0,3,11 -Action Allow\n")},
        {'title': L('Linux, nftables : mode --lan et sondes', 'Linux, nftables: --lan mode and probes'), 'lang': 'sh',
         'code': L(
             "nft add rule inet filter input ip saddr 192.0.2.0/24 tcp dport 8137 accept   # interface --lan\n"
             "nft add rule inet filter input udp dport 67 accept                           # DHCPOFFER (détection DHCP)\n"
             "nft add rule inet filter input udp dport 50137 accept                        # sonde de boucle\n"
             "# ping sans root (socket ICMP « DGRAM ») pour le groupe de l'utilisateur\n"
             "sysctl -w net.ipv4.ping_group_range='0 2147483647'\n",
             "nft add rule inet filter input ip saddr 192.0.2.0/24 tcp dport 8137 accept   # --lan UI\n"
             "nft add rule inet filter input udp dport 67 accept                           # DHCPOFFER (DHCP detection)\n"
             "nft add rule inet filter input udp dport 50137 accept                        # loop probe\n"
             "# unprivileged ping (ICMP \"DGRAM\" socket) for the user's group\n"
             "sysctl -w net.ipv4.ping_group_range='0 2147483647'\n")},
        {'title': L('Contrôleurs de domaine : flux entrants depuis le poste ASK', 'Domain controllers: inbound flows from the ASK workstation'), 'lang': 'powershell',
         'code': L(
             "$ask = '192.0.2.10'   # poste ASK (RSAT)\n"
             "New-NetFirewallRule -DisplayName 'ASK vers DC (TCP)' -Direction Inbound -Protocol TCP -LocalPort 135,389,88,445,3268,5985,9389 -RemoteAddress $ask -Action Allow\n"
             "New-NetFirewallRule -DisplayName 'ASK vers DC (RPC dynamique)' -Direction Inbound -Protocol TCP -LocalPort RPC -RemoteAddress $ask -Action Allow\n",
             "$ask = '192.0.2.10'   # ASK workstation (RSAT)\n"
             "New-NetFirewallRule -DisplayName 'ASK to DC (TCP)' -Direction Inbound -Protocol TCP -LocalPort 135,389,88,445,3268,5985,9389 -RemoteAddress $ask -Action Allow\n"
             "New-NetFirewallRule -DisplayName 'ASK to DC (dynamic RPC)' -Direction Inbound -Protocol TCP -LocalPort RPC -RemoteAddress $ask -Action Allow\n")},
    ],
}
