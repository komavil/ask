# ASK — Ports et flux réseau

ASK est un exécutable unique (Windows, Linux) dont l'interface web écoute par défaut sur 127.0.0.1:8137 : rien n'est joignable depuis le réseau tant que --lan n'est pas donné (et --lan exige un jeton ASK_TOKEN). Tous les autres flux sont des sondes que l'administrateur lance vers ses propres cibles (bornées par ASK_ALLOWED_NETS) et quelques téléchargements HTTPS optionnels.

## Tableau des flux

| Source | Destination | Port | Protocole | Sens | Service | Obligatoire | Chiffré | Défaut | Où le changer |
|---|---|---|---|---|---|---|---|---|---|
| Navigateur (même poste) | ASK 127.0.0.1 | 8137 | TCP | local | interface web + API (HTTP) | oui | non (boucle locale) | 8137 ; double-clic : repli 8080, 8200, 8888, 8090, 9137, puis port libre | ask serve -p PORT ; service : Système › Service (port) |
| Navigateur du réseau | ASK 0.0.0.0 | 8137 | TCP | entrant | interface web (mode --lan, jeton requis) | optionnel | non (HTTP) : mettre un proxy TLS devant | coupé | ask serve --lan -p PORT + ASK_TOKEN ; ASK_ALLOWED_HOSTS |
| Navigateur | Reverse proxy TLS | 443 | TCP | entrant | interface web HTTPS (conteneur) | optionnel | oui | 443 | configuration du proxy |
| Poste ASK | Cibles (hôtes, routeurs) | — | ICMP | sortant | ping, ping continu, ping en doublons (boucle) | optionnel | non | echo request / reply | Linux sans root : sysctl net.ipv4.ping_group_range |
| Poste ASK | Cibles (hôtes, routeurs) | 33434-34433 | UDP | sortant | traceroute (Linux) ; retours ICMP « TTL dépassé » / « port injoignable » | optionnel | non | 33434 + n° de sonde | fixe |
| Poste ASK | Cibles (hôtes, routeurs) | — | ICMP | sortant | traceroute (Windows, comme tracert) ; « où ça bloque » sous Windows | optionnel | non | echo à TTL croissant | fixe |
| Poste ASK | Cibles (hôtes, routeurs) | 1-65535 | TCP | sortant | « où ça bloque » (Linux : SYN à TTL croissant) | optionnel | non | saisi | Réseau › Où ça bloque |
| Poste ASK | Cibles (hôtes, routeurs) | 1-65535 | TCP | sortant | test de port (connexion complète) ; contrôle planifié s_port_port | optionnel | non | saisi | Réseau › Port ; Synthèse |
| Poste ASK | Serveurs DNS du poste | 53 | TCP+UDP | sortant | résolution A/AAAA/PTR (résolveur du système ; TCP si réponse tronquée) | optionnel | non | 53 | DNS de la carte réseau |
| Poste ASK | Switchs, routeurs | 161 | UDP | sortant | SNMP v2c : scan, port d'une MAC, santé, STP, boucle, cartographie | optionnel | non (communauté en clair) | 161 | fixe |
| Poste ASK | Switchs, routeurs | 22 | TCP | sortant | cartographie LLDP/CDP par SSH (ssh / plink du système) | optionnel | oui | 22 | fixe (port standard) |
| Poste ASK | Segment local (diffusion) | 50137 | UDP | sortant | sonde de boucle : diffusion 255.255.255.255, écoute du même port | optionnel | non | 50137 | Commutation › Boucle (port) |
| Poste ASK | Segment local (diffusion) | 67 | UDP | sortant | détection DHCP : DHCPDISCOVER (giaddr = poste) | optionnel | non | 67 | fixe ; droits administrateur |
| Serveurs DHCP | Poste ASK | 67 | UDP | entrant | DHCPOFFER renvoyés en unicast vers le poste | optionnel | non | 67 | fixe |
| Switch d'accès | Poste ASK | — | — | entrant | LLDP / CDP (trames Ethernet, niveau 2 : aucun port IP ; Linux, NET_RAW) | optionnel | non | écoute passive | Découverte › Interface |
| Poste ASK (DC ou RSAT) | Contrôleurs de domaine | 135, 49152-65535 | TCP | sortant | RPC : repadmin, dcdiag, nltest, cmdlets DHCP | pour les pages AD | authentifié Kerberos, chiffrement RPC selon la commande | 135 + plage dynamique Windows | côté Windows (netsh int ipv4 set dynamicport) |
| Poste ASK (DC ou RSAT) | Contrôleurs de domaine | 9389 | TCP | sortant | ADWS : Get-ADDomainController, Get-ADObject (objets non répliqués) | pour les pages AD | oui | 9389 | fixe |
| Poste ASK (DC ou RSAT) | Contrôleurs de domaine | 5985 | TCP | sortant | WinRM (Get-CimInstance) : DNS, heure, journaux, disque, DFSR du diagnostic | pour le diagnostic AD | oui (Kerberos) | 5985 | fixe |
| Poste ASK (DC ou RSAT) | Contrôleurs de domaine | 445 | TCP | sortant | SMB : ACL de \\DC\SYSVOL ; contrôle de port | pour le diagnostic AD | selon la signature / le chiffrement SMB | 445 | fixe |
| Poste ASK (DC ou RSAT) | Contrôleurs de domaine | 389, 88, 3268 | TCP | sortant | contrôle « ports » du diagnostic (Test-NetConnection) : LDAP, Kerberos, GC | optionnel | connexion seulement (aucune donnée) | liste fixe 135, 389, 88, 445, 3268 | fixe |
| Poste ASK | Relais SMTP | 25 / 587 / 465 | TCP | sortant | email de synthèse et d'alerte | optionnel | ssl=1 : STARTTLS (587) ou TLS (465) ; ssl=0 : clair | 25 | Système › Général (smtp, smtp_port, ssl) |
| Poste ASK | api.github.com | 443 | TCP | sortant | recherche de mise à jour : dernière release du dépôt (aucune donnée envoyée) | optionnel | oui | seulement sur accord (question au 1er lancement : toutes les 24 h) ou bouton « Rechercher maintenant » | Système › Mise à jour (recherche automatique) ; update_repo= vide dans le fichier de configuration = aucun appel |
| Poste ASK | github.com, objects.githubusercontent.com, release-assets.githubusercontent.com | 443 | TCP | sortant | téléchargement de la nouvelle version et de SHA256SUMS (redirections limitées à ces hôtes) | optionnel | oui | seulement au clic sur « Télécharger et installer » | Système › Mise à jour |
| Poste ASK | download.db-ip.com, www.wireshark.org | 443 | TCP | sortant | bases hors ligne GeoIP/ASN (DB-IP Lite) et constructeurs MAC (manuf) | optionnel | oui | à la demande ; mensuel si geoip_auto / oui_auto | Système › Bases |
| Poste ASK | Hyperviseurs (ESXi, vCenter, Proxmox, Hyper-V) | * | TCP | sortant | déploiement par ansible-playbook (dossier deploy/ fourni à part) | optionnel | selon le playbook | ports définis par les playbooks | playbooks du dossier deploy/ |
| Clients du réseau partagé | Poste ASK (ICS Windows) | 67 | UDP | entrant | DHCP servi par Windows (partage automatique) | optionnel | non | 67 | Découverte › Partage (mode) |
| Clients du réseau partagé | Poste ASK (ICS Windows) | 53 | UDP | entrant | relais DNS de Windows (partage automatique) | optionnel | non | 53 | Découverte › Partage (mode) |
| Clients du réseau partagé | Internet | 1-65535 | TCP+UDP | sortant | trafic traduit (NAT ICS ou WinNAT) par la carte WAN | optionnel | celui des clients | — | Découverte › Partage |

### Remarques

- Sans --lan, ASK n'écoute que sur 127.0.0.1 : aucune règle entrante n'est nécessaire. Avec --lan, le serveur refuse de démarrer sans ASK_TOKEN ; ASK_ALLOWED_HOSTS filtre l'en-tête Host.
- ASK_ALLOWED_NETS (CIDR séparés par des virgules) borne toutes les sondes (ping, traceroute, port, SNMP, SSH) ; vide = aucune restriction (poste d'administration).
- Les pages Active Directory lancent les outils Windows (repadmin, dcdiag, nltest, module ActiveDirectory) depuis un DC ou un poste RSAT : les flux AD sont ceux de ces outils.
- Le partage de connexion (Windows) configure ICS ou WinNAT : DHCP, DNS et NAT sont alors servis par Windows, pas par ASK.
- En conteneur : ping sans privilège = sysctl net.ipv4.ping_group_range sur l'hôte ; l'écoute LLDP/CDP exige NET_RAW ; la détection DHCP exige le port 67 (privilégié).
- La version 1 (nettool) utilise les mêmes ports (8137, 33434, 50137, 67, 161).

## Schémas de déploiement

### Poste d'administration (Windows ou Linux), réseau et switchs

Usage courant : double-clic, interface sur 127.0.0.1:8137, sondes vers les cibles.

![Poste d'administration (Windows ou Linux), réseau et switchs](images/ports-poste-fr.svg)

### Pages Active Directory : ASK sur un DC ou un poste RSAT

Les flux sont ceux des outils Windows lancés par ASK (repadmin, dcdiag, nltest, PowerShell).

![Pages Active Directory : ASK sur un DC ou un poste RSAT](images/ports-ad-fr.svg)

### Mode réseau (--lan) ou conteneur derrière un reverse proxy TLS

Jeton ASK_TOKEN obligatoire, ASK_ALLOWED_HOSTS et ASK_ALLOWED_NETS conseillés.

![Mode réseau (--lan) ou conteneur derrière un reverse proxy TLS](images/ports-lan-fr.svg)

### Partage de connexion (Windows) et déploiement

Le poste redistribue sa carte WAN vers la carte Ethernet ; Windows sert DHCP, DNS et NAT.

![Partage de connexion (Windows) et déploiement](images/ports-partage-fr.svg)

## Règles de pare-feu (annexe)

### Windows (PowerShell administrateur) : mode --lan et sondes

```powershell
# Interface en mode --lan, depuis le réseau d'administration seulement
New-NetFirewallRule -DisplayName 'ASK 8137' -Direction Inbound -Protocol TCP -LocalPort 8137 -RemoteAddress 192.0.2.0/24 -Action Allow
# Détection DHCP : réponses DHCPOFFER vers le port 67 du poste
New-NetFirewallRule -DisplayName 'ASK DHCP 67' -Direction Inbound -Protocol UDP -LocalPort 67 -Action Allow
# Sonde de boucle : retour de la diffusion sur 50137
New-NetFirewallRule -DisplayName 'ASK boucle 50137' -Direction Inbound -Protocol UDP -LocalPort 50137 -RemoteAddress LocalSubnet -Action Allow
# Traceroute / ping : réponses ICMP (TTL dépassé, injoignable, echo reply)
New-NetFirewallRule -DisplayName 'ASK ICMP' -Direction Inbound -Protocol ICMPv4 -IcmpType 0,3,11 -Action Allow
```

### Linux, nftables : mode --lan et sondes

```sh
nft add rule inet filter input ip saddr 192.0.2.0/24 tcp dport 8137 accept   # interface --lan
nft add rule inet filter input udp dport 67 accept                           # DHCPOFFER (détection DHCP)
nft add rule inet filter input udp dport 50137 accept                        # sonde de boucle
# ping sans root (socket ICMP « DGRAM ») pour le groupe de l'utilisateur
sysctl -w net.ipv4.ping_group_range='0 2147483647'
```

### Contrôleurs de domaine : flux entrants depuis le poste ASK

```powershell
$ask = '192.0.2.10'   # poste ASK (RSAT)
New-NetFirewallRule -DisplayName 'ASK vers DC (TCP)' -Direction Inbound -Protocol TCP -LocalPort 135,389,88,445,3268,5985,9389 -RemoteAddress $ask -Action Allow
New-NetFirewallRule -DisplayName 'ASK vers DC (RPC dynamique)' -Direction Inbound -Protocol TCP -LocalPort RPC -RemoteAddress $ask -Action Allow
```

_Page générée par tools/docs/schema-ports.py à partir de tools/docs/ports_data.py._
