// SPDX-License-Identifier: AGPL-3.0-or-later
//! Diagnostic des causes de réplication AD cassée : DNS, horloge, ports,
//! USN rollback, tombstone, SYSVOL/NETLOGON, ACL SYSVOL, DFSR, disque, canal
//! sécurisé. Chaque contrôle tourne dans SON processus PowerShell, en
//! parallèle, avec un délai ; il émet `id<TAB>sévérité<TAB>DC<TAB>détail`.
//! La liste des DC est transmise par variable d'environnement (`ASK_DCS`).

use crate::{msg, Msg};
use crate::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

/// (id, libellé, conseil) — ordre d'affichage.
const CHECKS: &[(&str, &str, &str)] = &[
    ("dns", "DNS des contrôleurs de domaine",
     "Cause n°1. Chaque DC doit pointer son DNS vers un autre DC (jamais une IP publique type 1.1.1.1). Diag : dcdiag /test:dns."),
    ("time", "Décalage d'horloge",
     "Skew > 5 min entre DC → Kerberos refuse (« Accès refusé »). Le PDC est la source de temps. Diag : w32tm /monitor."),
    ("ports", "Ports AD (réseau / pare-feu)",
     "RPC 135 + plage dynamique, LDAP 389, Kerberos 88, SMB 445, GC 3268. Diag : Test-NetConnection -Port <p>."),
    ("usn", "USN rollback / restauration de snapshot",
     "Restaurer un DC par snapshot met NTDS en quarantaine de réplication. Ne jamais restaurer un DC par snapshot — utiliser la sauvegarde système AD."),
    ("tombstone", "Tombstone lifetime dépassé",
     "DC éteint plus longtemps que la durée de tombstone (180 j par défaut) → objets « lingering », rebranchement dangereux. Diag : repadmin /showrepl."),
    ("sysvol", "Partages SYSVOL / NETLOGON",
     "Présence des partages SYSVOL et NETLOGON (publiés par Netlogon). Absents → les GPO/scripts ne sont plus servis aux clients."),
    ("sysvolacl", "Droits NTFS sur SYSVOL",
     "Si « Utilisateurs authentifiés » (ou Tout le monde) perd la Lecture/Exécution sur SYSVOL, les GPO ne s'appliquent plus (piège post-MS16-072). Diag : Get-Acl \\\\<dc>\\SYSVOL."),
    ("dfsr", "Réplication SYSVOL (DFSR)",
     "Santé de la réplication SYSVOL entre DC (DFS-R, distinct de l'annuaire). Si l'état n'est pas « Normal » (erreur, journal wrap…), les GPO ne se synchronisent plus entre DC. Diag : dfsrdiag ReplicationState ; Get-DfsrBacklog."),
    ("disk", "Espace disque (NTDS.dit)",
     "Disque plein → NTDS.dit ne peut plus écrire, la réplication s'arrête."),
    ("securechannel", "Canal sécurisé (Netlogon)",
     "Sur un DC, le canal sécurisé se vérifie via le service Netlogon (auth + réplication en dépendent). S'il est arrêté, l'authentification du DC est KO. Diag : nltest /sc_verify:<domaine>."),
];

/// Nom d'un contrôle dans les messages (email, journal).
pub fn title(id: &str) -> Msg {
    match id {
        "dns" => msg!("chk.dns"),
        "time" => msg!("chk.time"),
        "ports" => msg!("chk.ports"),
        "usn" => msg!("chk.usn"),
        "tombstone" => msg!("chk.tombstone"),
        "sysvol" => msg!("chk.sysvol"),
        "sysvolacl" => msg!("chk.sysvolacl"),
        "dfsr" => msg!("chk.dfsr"),
        "disk" => msg!("chk.disk"),
        "securechannel" => msg!("chk.securechannel"),
        other => Msg::raw(other),
    }
}

/// Commandes natives à lancer en complément.
const COMMANDS: &[&str] = &[
    "repadmin /replsummary",
    "repadmin /showrepl",
    "dcdiag /test:replications",
    "dcdiag /test:dns",
];

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Item {
    pub dc: Msg,
    pub severity: String,
    pub detail: Msg,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub id: &'static str,
    pub label: &'static str,
    pub severity: &'static str,
    pub hint: &'static str,
    pub items: Vec<Item>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub checks: Vec<Check>,
    pub commands: Vec<&'static str>,
}

/// Pire sévérité (error > warn > ok > skip).
pub fn worst(items: &[Item]) -> &'static str {
    let rank = |s: &str| match s {
        "error" => 3,
        "warn" => 2,
        "ok" => 1,
        _ => 0,
    };
    match items.iter().map(|i| rank(&i.severity)).max().unwrap_or(0) {
        3 => "error",
        2 => "warn",
        1 => "ok",
        _ => "skip",
    }
}

pub fn build(by_id: &HashMap<String, Vec<Item>>) -> Report {
    Report {
        checks: CHECKS
            .iter()
            .map(|(id, label, hint)| {
                let items = by_id.get(*id).cloned().unwrap_or_default();
                Check { id, label, severity: if items.is_empty() { "skip" } else { worst(&items) }, hint, items }
            })
            .collect(),
        commands: COMMANDS.to_vec(),
    }
}

/// Texte d'une ligne de contrôle : `code<TAB>nom=valeur…` (codes `diag.…`), sinon texte brut du système.
fn coded(s: &str) -> Msg {
    let mut p = s.trim().split('\t');
    let id = p.next().unwrap_or("");
    if !id.starts_with("diag.") || !ask_msg::catalog().contains_key(id) {
        return Msg::raw(s.trim());
    }
    p.filter_map(|a| a.split_once('=')).fold(Msg::new(id), |m, (k, v)| if k == "gb" || k == "s" { m.with(k, crate::dec(v)) } else { m.with(k, v.trim()) })
}

/// Lignes `id<TAB>sévérité<TAB>DC<TAB>détail` → id → éléments (ids inconnus ignorés).
pub fn parse(out: &str) -> HashMap<String, Vec<Item>> {
    let valid: HashSet<&str> = CHECKS.iter().map(|(id, _, _)| *id).collect();
    let mut by_id: HashMap<String, Vec<Item>> = HashMap::new();
    for line in out.lines() {
        let p: Vec<&str> = line.splitn(4, '\t').collect();
        if p.len() == 4 && valid.contains(p[0]) {
            by_id.entry(p[0].to_string()).or_default().push(Item { severity: p[1].trim().to_string(), dc: coded(p[2]), detail: coded(p[3]) });
        }
    }
    by_id
}

/// Contrôle construit à partir des éléments d'un seul identifiant.
pub fn check_of(id: &str, items: Vec<Item>) -> Option<Check> {
    CHECKS.iter().find(|(i, _, _)| *i == id).map(|(id, label, hint)| Check { id, label, severity: if items.is_empty() { "skip" } else { worst(&items) }, hint, items })
}

/// (id, libellé) de tous les contrôles, dans l'ordre d'affichage.
pub fn check_list() -> Vec<(&'static str, &'static str)> {
    CHECKS.iter().map(|(id, label, _)| (*id, *label)).collect()
}

/// Éléments d'un contrôle à partir de la sortie de SON processus (repli
/// « non vérifié » si rien n'est sorti).
pub fn items_for(id: &str, out: &str, err: &str) -> Vec<Item> {
    let items = parse(out).remove(id).unwrap_or_default();
    if !items.is_empty() {
        return items;
    }
    let e = err.trim();
    let detail = if e.is_empty() { msg!("diag.no_output") } else { msg!("common.failed_with", e = e.lines().next().unwrap_or(e)) };
    vec![Item { dc: Msg::default(), severity: "skip".into(), detail }]
}

#[cfg(not(windows))]
pub fn run_each(_on: &mut dyn FnMut(Check) -> bool) -> Result<usize> {
    Err(crate::Error::unsupported(msg!("diag.unsupported")))
}

/// Lance les contrôles en parallèle et appelle `on` dès que CHACUN se termine
/// (ordre d'arrivée). Renvoie le nombre de DC interrogés.
#[cfg(windows)]
pub fn run_each(on: &mut dyn FnMut(Check) -> bool) -> Result<usize> {
    use crate::{proc, Error};
    use std::time::Duration;

    const PREAMBLE: &str = "$ErrorActionPreference='Continue'; $T=[char]9\nfunction Emit($id,$sev,$scope,$code,$vals){ [Console]::Out.WriteLine((@($id,$sev,$scope,$code)+@($vals | Where-Object { $_ }) | ForEach-Object { ([string]$_) -replace '[\t\r\n]+',' ' }) -join $T) }\nImport-Module ActiveDirectory -ErrorAction SilentlyContinue\n$dcs=@($env:ASK_DCS -split \"`n\" | Where-Object { $_ }); $me=$env:COMPUTERNAME\n";

    let dcs_out = proc::powershell(
        "Import-Module ActiveDirectory -ErrorAction SilentlyContinue\nGet-ADDomainController -Filter * | ForEach-Object { [Console]::Out.WriteLine($_.HostName) }",
        &[],
        Duration::from_secs(60),
    )?;
    let dcs: Vec<String> = dcs_out.stdout_lossy().lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
    if dcs.is_empty() {
        let e = dcs_out.stderr_lossy();
        return Err(Error::failed(if e.trim().is_empty() {
            msg!("diag.no_dc")
        } else {
            e.trim().into()
        }));
    }
    let dcs_env = dcs.join("\n");
    let (tx, rx) = std::sync::mpsc::channel::<(&'static str, String, String)>();
    std::thread::scope(|s| {
        for (id, body) in CHECK_BODIES {
            let env = dcs_env.as_str();
            let tx = tx.clone();
            s.spawn(move || {
                let script = format!("{PREAMBLE}try {{\n{body}\n}} catch {{ Emit '{id}' 'skip' '' 'diag.raw_error' ('e='+$_.Exception.Message) }}\n");
                let r = match proc::powershell(&script, &[("ASK_DCS", env)], Duration::from_secs(240)) {
                    Ok(o) => (*id, o.stdout_lossy(), o.stderr_lossy()),
                    Err(e) => (*id, String::new(), e.to_string()),
                };
                let _ = tx.send(r);
            });
        }
        drop(tx);
        let mut listening = true;
        for (id, out, err) in rx {
            if listening {
                if let Some(c) = check_of(id, items_for(id, &out, &err)) {
                    listening = on(c);
                }
            }
        }
    });
    Ok(dcs.len())
}

/// Rapport complet (synthèse email, route JSON).
pub fn run() -> Result<Report> {
    let mut checks = Vec::new();
    run_each(&mut |c| {
        checks.push(c);
        true
    })?;
    checks.sort_by_key(|c| CHECKS.iter().position(|(i, _, _)| *i == c.id));
    Ok(Report { checks, commands: COMMANDS.to_vec() })
}

/// Variante en direct : `start {total, checks:[{id,label}]}`, un `check`
/// par contrôle terminé, puis `done {commands, secs}`. `demo` rejoue les
/// données de démonstration avec de courts délais.
pub fn stream(demo_mode: bool, sink: &mut dyn crate::stream::Sink) -> Result<()> {
    use serde_json::json;
    let t0 = std::time::Instant::now();
    let list: Vec<_> = CHECKS.iter().map(|(id, label, _)| json!({ "id": id, "label": label })).collect();
    if !sink.emit("start", json!({ "total": CHECKS.len(), "checks": list })) {
        return Ok(());
    }
    if demo_mode {
        for (i, c) in demo().checks.into_iter().enumerate() {
            std::thread::sleep(std::time::Duration::from_millis(220 + (i as u64 % 3) * 140));
            if !sink.emit("check", serde_json::to_value(&c).unwrap_or_default()) {
                return Ok(());
            }
        }
    } else {
        run_each(&mut |c| sink.emit("check", serde_json::to_value(&c).unwrap_or_default()))?;
    }
    sink.emit("done", json!({ "commands": COMMANDS, "secs": crate::ping::round3(t0.elapsed().as_secs_f64()) }));
    Ok(())
}

/// Corps PowerShell de chaque contrôle.
#[cfg(windows)]
const CHECK_BODIES: &[(&str, &str)] = &[
    ("dns", r#"
foreach($dc in $dcs){
  try {
    $cfg = Get-CimInstance -ComputerName $dc -Class Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' -ErrorAction Stop
    $dns=@(); foreach($c in $cfg){ if($c.DNSServerSearchOrder){ $dns += $c.DNSServerSearchOrder } }
    $dns=$dns | Select-Object -Unique
    if(-not $dns){ Emit 'dns' 'warn' $dc 'diag.dns_none'; continue }
    $bad=@(); $other=$false
    foreach($ip in $dns){
      if($ip -eq '127.0.0.1' -or $ip -eq '::1'){ continue }
      $priv = ($ip -match '^10\.') -or ($ip -match '^192\.168\.') -or ($ip -match '^172\.(1[6-9]|2[0-9]|3[0-1])\.') -or ($ip -match '^fe80') -or ($ip -match '^fd')
      if(-not $priv){ $bad += $ip }
      $other=$true
    }
    if($bad){ Emit 'dns' 'error' $dc 'diag.dns_public' ('list='+($bad -join ', ')) }
    elseif(-not $other){ Emit 'dns' 'warn' $dc 'diag.dns_self' }
    else { Emit 'dns' 'ok' $dc ($dns -join ', ') }
  } catch { Emit 'dns' 'skip' $dc 'diag.unreachable' }
}
"#),
    ("time", r#"
foreach($dc in $dcs){
  try {
    $u=Get-CimInstance -ComputerName $dc -ClassName Win32_UTCTime -ErrorAction Stop
    $rt=[datetime]::new([int]$u.Year,[int]$u.Month,[int]$u.Day,[int]$u.Hour,[int]$u.Minute,[int]$u.Second,[System.DateTimeKind]::Utc)
    $sec=[int][math]::Abs(([datetime]::UtcNow - $rt).TotalSeconds)
    if($sec -gt 300){ Emit 'time' 'error' $dc 'diag.time_ko' ('s='+$sec) }
    elseif($sec -gt 60){ Emit 'time' 'warn' $dc 'diag.time_warn' ('s='+$sec) }
    else { Emit 'time' 'ok' $dc ($sec.ToString()+'s') }
  } catch { Emit 'time' 'skip' $dc 'diag.time_error' ('e='+$_.Exception.Message) }
}
"#),
    ("ports", r#"
$ports=135,389,88,445,3268
foreach($dc in $dcs){
  $closed=@()
  foreach($p in $ports){
    try { $ok=(Test-NetConnection -ComputerName $dc -Port $p -WarningAction SilentlyContinue -ErrorAction Stop).TcpTestSucceeded } catch { $ok=$false }
    if(-not $ok){ $closed += $p }
  }
  if($closed){ Emit 'ports' 'error' $dc 'diag.ports_closed' ('list='+($closed -join ', ')) }
  else { Emit 'ports' 'ok' $dc 'diag.ports_open' }
}
"#),
    ("usn", r#"
foreach($dc in $dcs){
  try {
    $ev=Get-CimInstance -ComputerName $dc -OperationTimeoutSec 45 -Query "SELECT EventCode FROM Win32_NTLogEvent WHERE Logfile='Directory Service' AND (EventCode=2095 OR EventCode=2103)" -ErrorAction Stop
    if($ev){ Emit 'usn' 'error' $dc 'diag.usn_ko' }
    else { Emit 'usn' 'ok' $dc 'diag.usn_ok' }
  } catch { Emit 'usn' 'skip' $dc 'diag.log_unreachable' }
}
"#),
    ("tombstone", r#"
foreach($dc in $dcs){
  try {
    $ev=Get-CimInstance -ComputerName $dc -OperationTimeoutSec 45 -Query "SELECT EventCode FROM Win32_NTLogEvent WHERE Logfile='Directory Service' AND EventCode=2042" -ErrorAction Stop
    if($ev){ Emit 'tombstone' 'error' $dc 'diag.tombstone_ko' }
    else { Emit 'tombstone' 'ok' $dc 'OK' }
  } catch { Emit 'tombstone' 'skip' $dc 'diag.log_unreachable' }
}
"#),
    ("sysvol", r#"
foreach($dc in $dcs){
  try {
    $sh=Get-CimInstance -ComputerName $dc -Class Win32_Share -ErrorAction Stop | Select-Object -ExpandProperty Name
    $miss=@('SYSVOL','NETLOGON') | Where-Object { $sh -notcontains $_ }
    if($miss){ Emit 'sysvol' 'error' $dc 'diag.sysvol_ko' ('list='+($miss -join ', ')) }
    else { Emit 'sysvol' 'ok' $dc 'diag.sysvol_ok' }
  } catch { Emit 'sysvol' 'skip' $dc 'diag.unreachable' }
}
"#),
    ("sysvolacl", r#"
foreach($dc in $dcs){
  try {
    $acl=Get-Acl ("\\"+$dc+"\SYSVOL") -ErrorAction Stop
    $okRead=$false
    foreach($ace in $acl.Access){
      if($ace.AccessControlType -ne 'Allow'){ continue }
      try { $sid=$ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $sid=$ace.IdentityReference.Value }
      if($sid -eq 'S-1-5-11' -or $sid -eq 'S-1-1-0'){
        if("$($ace.FileSystemRights)" -match 'Read|Modify|FullControl'){ $okRead=$true }
      }
    }
    if($okRead){ Emit 'sysvolacl' 'ok' $dc 'diag.acl_ok' }
    else { Emit 'sysvolacl' 'error' $dc 'diag.acl_ko' }
  } catch { Emit 'sysvolacl' 'skip' $dc 'diag.acl_error' ('e='+$_.Exception.Message) }
}
"#),
    ("dfsr", r#"
foreach($dc in $dcs){
  try {
    $rf=Get-CimInstance -ComputerName $dc -Namespace 'root\MicrosoftDFS' -ClassName DfsrReplicatedFolderInfo -Filter "ReplicatedFolderName='SYSVOL Share'" -ErrorAction Stop
    if(-not $rf){ Emit 'dfsr' 'skip' $dc 'diag.dfsr_none'; continue }
    $st=[int]($rf | Select-Object -First 1 -ExpandProperty State)
    if($st -eq 4){ Emit 'dfsr' 'ok' $dc 'diag.dfsr_ok' }
    elseif($st -eq 5){ Emit 'dfsr' 'error' $dc 'diag.dfsr_ko' }
    elseif($st -eq 0){ Emit 'dfsr' 'warn' $dc 'diag.dfsr_0' }
    elseif($st -eq 1){ Emit 'dfsr' 'warn' $dc 'diag.dfsr_1' }
    elseif($st -eq 2){ Emit 'dfsr' 'warn' $dc 'diag.dfsr_2' }
    elseif($st -eq 3){ Emit 'dfsr' 'warn' $dc 'diag.dfsr_3' }
    else { Emit 'dfsr' 'warn' $dc 'diag.dfsr_state' ('n='+$st) }
  } catch { Emit 'dfsr' 'skip' $dc 'diag.dfsr_error' ('e='+$_.Exception.Message) }
}
"#),
    ("disk", r#"
foreach($dc in $dcs){
  try {
    $os=Get-CimInstance -ComputerName $dc -Class Win32_OperatingSystem -ErrorAction Stop
    $drv=$os.SystemDirectory.Substring(0,2)
    $d=Get-CimInstance -ComputerName $dc -Class Win32_LogicalDisk -Filter ("DeviceID='"+$drv+"'") -ErrorAction Stop
    $gb=[math]::Round($d.FreeSpace/1GB,1); $pct=[math]::Round(100*$d.FreeSpace/$d.Size,0)
    if($d.FreeSpace -lt 1GB -or $pct -lt 5){ Emit 'disk' 'error' $dc 'diag.disk' @(('gb='+$gb),('pct='+$pct),('drive='+$drv)) }
    elseif($pct -lt 10){ Emit 'disk' 'warn' $dc 'diag.disk' @(('gb='+$gb),('pct='+$pct),('drive='+$drv)) }
    else { Emit 'disk' 'ok' $dc 'diag.disk' @(('gb='+$gb),('pct='+$pct),('drive='+$drv)) }
  } catch { Emit 'disk' 'skip' $dc 'diag.disk_error' }
}
"#),
    ("securechannel", r#"
foreach($dc in $dcs){
  try {
    $svc=Get-CimInstance -ComputerName $dc -Class Win32_Service -Filter "Name='Netlogon'" -ErrorAction Stop
    if($svc -and $svc.State -eq 'Running'){ Emit 'securechannel' 'ok' $dc 'diag.netlogon_ok' }
    else { Emit 'securechannel' 'error' $dc 'diag.netlogon_ko' ('state='+$svc.State) }
  } catch { Emit 'securechannel' 'skip' $dc 'diag.svc_error' }
}
"#),
];

/// Données de démonstration (mélange de cas).
pub fn demo() -> Report {
    let lines = "\
dns\terror\tdc-01\tdiag.d_nxdomain\thost=dc-04.corp.example\n\
dns\tok\tdc-02\tdiag.d_resolved\n\
dns\tok\tdc-03\tdiag.d_resolved\n\
dns\terror\tdc-04\tdiag.d_missing\thost=_ldap._tcp.dc._msdcs\n\
time\tok\tdc-01\tdiag.d_pdc\n\
time\tok\tdc-02\tdiag.d_offset\ts=+0.4\n\
time\twarn\tdc-03\t+2 min 41 s\n\
time\tok\tdc-04\tdiag.d_offset\ts=−1.2\n\
ports\terror\tdc-01 → dc-04\tdiag.d_filtered\n\
ports\tok\tdiag.d_pairs\tdiag.d_all_open\n\
usn\tok\tdc-01\tdiag.usn_ok\n\
usn\tok\tdc-02\tdiag.usn_ok\n\
usn\tok\tdc-03\tdiag.usn_ok\n\
usn\tok\tdc-04\tdiag.usn_ok\n\
tombstone\tok\tdc-01\tdiag.d_last\n\
sysvol\tok\tdc-01\tdiag.sysvol_ok\n\
sysvol\tok\tdc-04\tdiag.sysvol_ok\n\
sysvolacl\tok\tdc-01\tdiag.acl_ok\n\
dfsr\terror\tdc-01\tdiag.d_backlog\n\
dfsr\tok\tdc-02\tdiag.d_normal\n\
dfsr\tok\tdc-03\tdiag.d_normal\n\
dfsr\tok\tdc-04\tdiag.d_normal\n\
disk\twarn\tdc-02\tdiag.disk\tgb=4.1\tpct=8\tdrive=C:\n\
disk\tok\tdiag.d_others\tdiag.d_disk\n\
securechannel\tok\tdc-01\tdiag.netlogon_ok\n";
    build(&parse(lines))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_demo_emits_every_check() {
        let mut c = crate::stream::Collect::default();
        stream(true, &mut c).unwrap();
        assert_eq!(c.0.first().unwrap().0, "start");
        assert_eq!(c.0.iter().filter(|(e, _)| e == "check").count(), CHECKS.len());
        assert_eq!(c.0.last().unwrap().0, "done");
        assert_eq!(items_for("dns", "", "boom\nx")[0].detail, "échec : boom");
        assert!(check_of("nope", vec![]).is_none());
    }

    #[test]
    fn worst_severity() {
        let mk = |s: &str| Item { dc: "d".into(), severity: s.into(), detail: Msg::default() };
        assert_eq!(worst(&[mk("ok"), mk("error"), mk("warn")]), "error");
        assert_eq!(worst(&[mk("ok"), mk("warn")]), "warn");
        assert_eq!(worst(&[mk("ok"), mk("skip")]), "ok");
        assert_eq!(worst(&[mk("skip")]), "skip");
        assert_eq!(worst(&[]), "skip");
    }

    #[test]
    fn parse_and_build() {
        let r = build(&parse("dns\terror\tdc3\tDNS public : 203.0.113.1\ndns\tok\tdc1\t192.0.2.1\ninconnu\terror\tx\tignore\n"));
        let dns = r.checks.iter().find(|c| c.id == "dns").unwrap();
        assert_eq!(dns.severity, "error");
        assert_eq!(dns.items.len(), 2);
        assert_eq!(r.checks.iter().find(|c| c.id == "time").unwrap().severity, "skip");
        assert!(!serde_json::to_string(&r).unwrap().contains("ignore"));
        assert!(r.commands.contains(&"repadmin /replsummary"));
    }

    #[test]
    fn demo_covers_all_checks() {
        let d = demo();
        assert_eq!(d.checks.len(), CHECKS.len());
        assert!(d.checks.iter().all(|c| !c.items.is_empty()), "chaque contrôle a au moins un cas");
    }
}
