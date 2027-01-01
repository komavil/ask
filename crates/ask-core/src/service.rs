// SPDX-License-Identifier: AGPL-3.0-or-later
//! Service Windows « ASK » : l'interface web tourne en arrière-plan
//! (démarrage automatique, sans session ouverte). FFI directe vers advapi32.
//!
//!   ask install-service [-p PORT] [--lan] [--account DOM\\compte]
//!   ask uninstall-service
//!   ask service              point d'entrée appelé par le SCM
//!
//! Le mot de passe du compte de service passe par `ChangeServiceConfigW`
//! (jamais en ligne de commande), et le droit « ouvrir une session en tant
//! que service » est accordé via LSA.

use crate::{msg, Msg};
use crate::{validate, Error, Result};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Status {
    pub status: Msg,
    /// `unknown` | `missing` | `running` | `stopped` | `starting` | `stopping` | `other` | `windows_only`
    pub state: &'static str,
    pub supported: bool,
}

/// Installe (ou met à jour) puis démarre le service. Compte vide = LocalSystem.
pub fn install(port: u16, lan: bool, account: &str, password: &str) -> Result<Msg> {
    let port = validate::port(u32::from(port))?;
    let account = if account.trim().is_empty() { String::new() } else { validate::windows_account(account)? };
    if !password.is_empty() {
        validate::secret(password)?;
    }
    if account.is_empty() && !password.is_empty() {
        return Err(Error::invalid(msg!("svc.pass_alone")));
    }
    #[cfg(windows)]
    {
        win::install_raw(port, lan, &account, password).map_err(Error::failed)?;
        Ok(if lan { msg!("svc.installed_lan", port = port) } else { msg!("svc.installed", port = port) })
    }
    #[cfg(not(windows))]
    {
        let _ = (port, lan, account);
        Err(crate::error::windows_only(msg!("svc.f_feature")))
    }
}

pub fn uninstall() -> Result<Msg> {
    #[cfg(windows)]
    {
        win::uninstall_raw().map_err(Error::failed)?;
        Ok(msg!("svc.deleted"))
    }
    #[cfg(not(windows))]
    Err(crate::error::windows_only(msg!("svc.f_feature")))
}

pub fn status() -> Status {
    #[cfg(windows)]
    {
        let state = win::status();
        let status = match state {
            "missing" => msg!("svc.s_missing"),
            "running" => msg!("svc.s_running"),
            "stopped" => msg!("svc.s_stopped"),
            "starting" => msg!("svc.s_starting"),
            "stopping" => msg!("svc.s_stopping"),
            "other" => msg!("svc.s_other"),
            _ => msg!("svc.s_unknown"),
        };
        Status { status, state, supported: true }
    }
    #[cfg(not(windows))]
    Status { status: msg!("svc.s_windows"), state: "windows_only", supported: false }
}

/// Après une mise à jour du service : arrêt, démarrage de la nouvelle version, puis `check` (le port répond)
/// pendant 30 s au plus. Échec : arrêt, `restore` (ancienne version remise en place), redémarrage.
pub fn restart_after_update(check: &dyn Fn() -> bool, restore: &dyn Fn() -> bool) -> Result<Msg> {
    #[cfg(windows)]
    {
        win::restart_checked(check, restore).map(|_| msg!("svc.restarted")).map_err(Error::failed)
    }
    #[cfg(not(windows))]
    {
        let _ = (check, restore);
        Err(crate::error::windows_only(msg!("svc.f_feature")))
    }
}

/// Point d'entrée `ask service` : `serve(port, lan)` est appelé par le SCM.
pub fn dispatch(port: u16, lan: bool, serve: fn(u16, bool)) {
    #[cfg(windows)]
    win::dispatch(port, lan, serve);
    #[cfg(not(windows))]
    {
        let _ = (port, lan, serve);
        eprintln!("Le mode service est disponible uniquement sous Windows.");
    }
}

#[cfg(windows)]
#[allow(clippy::upper_case_acronyms, clippy::missing_safety_doc, unsafe_op_in_unsafe_fn)]
mod win {
    use crate::{msg, Msg};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU16, Ordering};
    use std::time::Duration;

    const SERVICE_WIN32_OWN_PROCESS: u32 = 0x10;
    const SERVICE_AUTO_START: u32 = 2;
    const SERVICE_ERROR_NORMAL: u32 = 1;
    const SERVICE_RUNNING: u32 = 4;
    const SERVICE_STOPPED: u32 = 1;
    const SERVICE_START_PENDING: u32 = 2;
    const SERVICE_STOP_PENDING: u32 = 3;
    const SERVICE_ACCEPT_STOP: u32 = 1;
    const SERVICE_CONTROL_STOP: u32 = 1;
    const SC_MANAGER_ALL_ACCESS: u32 = 0xF003F;
    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SERVICE_ALL_ACCESS: u32 = 0xF01FF;
    const SERVICE_QUERY_STATUS: u32 = 0x0004;
    const SERVICE_NO_CHANGE: u32 = 0xFFFFFFFF;

    #[repr(C)]
    struct ServiceStatus {
        service_type: u32,
        current_state: u32,
        controls_accepted: u32,
        win32_exit_code: u32,
        service_specific_exit_code: u32,
        check_point: u32,
        wait_hint: u32,
    }

    type ServiceMainFn = extern "system" fn(u32, *mut *mut u16);

    #[repr(C)]
    struct ServiceTableEntryW {
        service_name: *const u16,
        service_proc: Option<ServiceMainFn>,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn StartServiceCtrlDispatcherW(table: *const ServiceTableEntryW) -> i32;
        fn RegisterServiceCtrlHandlerW(name: *const u16, handler: extern "system" fn(u32)) -> isize;
        fn SetServiceStatus(handle: isize, status: *const ServiceStatus) -> i32;
        fn OpenSCManagerW(machine: *const u16, db: *const u16, access: u32) -> isize;
        #[allow(clippy::too_many_arguments)]
        fn CreateServiceW(
            scm: isize, name: *const u16, display: *const u16, access: u32, service_type: u32,
            start_type: u32, error_control: u32, binary_path: *const u16, load_order_group: *const u16,
            tag_id: *mut u32, dependencies: *const u16, service_start_name: *const u16, password: *const u16,
        ) -> isize;
        fn OpenServiceW(scm: isize, name: *const u16, access: u32) -> isize;
        #[allow(clippy::too_many_arguments)]
        fn ChangeServiceConfigW(
            svc: isize, service_type: u32, start_type: u32, error_control: u32, binary_path: *const u16,
            load_order_group: *const u16, tag_id: *mut u32, dependencies: *const u16,
            service_start_name: *const u16, password: *const u16, display_name: *const u16,
        ) -> i32;
        fn DeleteService(svc: isize) -> i32;
        fn StartServiceW(svc: isize, argc: u32, argv: *const *const u16) -> i32;
        fn ControlService(svc: isize, control: u32, status: *mut ServiceStatus) -> i32;
        fn QueryServiceStatus(svc: isize, status: *mut ServiceStatus) -> i32;
        fn CloseServiceHandle(h: isize) -> i32;
        // Résolution de nom → SID + attribution du droit « ouvrir une session en tant
        // que service » via LSA (sc.exe ne l'accorde PAS, contrairement à services.msc).
        #[allow(clippy::too_many_arguments)]
        fn LookupAccountNameW(
            system: *const u16, account: *const u16, sid: *mut u8, sid_len: *mut u32,
            domain: *mut u16, domain_len: *mut u32, use_: *mut u32,
        ) -> i32;
        fn LsaOpenPolicy(
            system: *const LsaUnicodeString, attrs: *const LsaObjectAttributes,
            access: u32, handle: *mut isize,
        ) -> i32;
        fn LsaAddAccountRights(
            handle: isize, sid: *const u8, rights: *const LsaUnicodeString, count: u32,
        ) -> i32;
        fn LsaClose(handle: isize) -> i32;
    }

    #[repr(C)]
    struct LsaUnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    #[repr(C)]
    struct LsaObjectAttributes {
        length: u32,
        root_directory: isize,
        object_name: *const LsaUnicodeString,
        attributes: u32,
        security_descriptor: *const std::ffi::c_void,
        security_quality_of_service: *const std::ffi::c_void,
    }

    static SVC_PORT: AtomicU16 = AtomicU16::new(8137);
    static SVC_LAN: AtomicBool = AtomicBool::new(false);
    static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
    static SERVE: std::sync::OnceLock<fn(u16, bool)> = std::sync::OnceLock::new();

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn set_status(state: u32, accept: u32) {
        let st = ServiceStatus {
            service_type: SERVICE_WIN32_OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            win32_exit_code: 0,
            service_specific_exit_code: 0,
            check_point: 0,
            wait_hint: 0,
        };
        // SAFETY: handle fourni par RegisterServiceCtrlHandlerW, structure valide.
        unsafe { SetServiceStatus(STATUS_HANDLE.load(Ordering::SeqCst), &st) };
    }

    extern "system" fn handler(ctrl: u32) {
        if ctrl == SERVICE_CONTROL_STOP {
            set_status(SERVICE_STOP_PENDING, 0);
            set_status(SERVICE_STOPPED, 0);
            std::process::exit(0);
        }
    }

    extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let name = wide("ASK");
        let h = unsafe { RegisterServiceCtrlHandlerW(name.as_ptr(), handler) };
        if h == 0 {
            return;
        }
        STATUS_HANDLE.store(h, Ordering::SeqCst);
        set_status(SERVICE_START_PENDING, 0);
        set_status(SERVICE_RUNNING, SERVICE_ACCEPT_STOP);
        // serve() boucle indéfiniment ; pas de navigateur en service (session 0).
        if let Some(serve) = SERVE.get() {
            serve(SVC_PORT.load(Ordering::SeqCst), SVC_LAN.load(Ordering::SeqCst));
        }
        set_status(SERVICE_STOPPED, 0);
    }

    /// Point d'entrée `ask service` : passe la main au gestionnaire de services.
    pub fn dispatch(port: u16, lan: bool, serve: fn(u16, bool)) {
        let _ = SERVE.set(serve);
        SVC_PORT.store(port, Ordering::SeqCst);
        SVC_LAN.store(lan, Ordering::SeqCst);
        let name = wide("ASK");
        let table = [
            ServiceTableEntryW { service_name: name.as_ptr(), service_proc: Some(service_main) },
            ServiceTableEntryW { service_name: std::ptr::null(), service_proc: None },
        ];
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 {
            eprintln!(
                "« ask service » est réservé au gestionnaire de services Windows.\n\
                 Utilise « ask install-service » pour l'installer, ou « ask serve » pour l'interface web directe."
            );
        }
    }

    /// Emplacement STABLE et accessible à LocalSystem : `%ProgramData%\ASK\ask.exe`.
    /// Le service y pointe toujours (jamais un profil utilisateur → « accès refusé »).
    fn target_exe() -> Result<PathBuf, Msg> {
        let pd = std::env::var("ProgramData").map_err(|_| msg!("svc.programdata"))?;
        let dir = PathBuf::from(pd).join("ASK");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(dir.join("ask.exe"))
    }

    unsafe fn stop_and_wait(svc: isize) {
        let mut st: ServiceStatus = std::mem::zeroed();
        ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(200));
            if QueryServiceStatus(svc, &mut st) != 0 && st.current_state == SERVICE_STOPPED {
                break;
            }
        }
    }

    unsafe fn start_service(svc: isize) -> Result<(), Msg> {
        for _ in 0..25 {
            if StartServiceW(svc, 0, std::ptr::null()) != 0 {
                return Ok(());
            }
            match std::io::Error::last_os_error().raw_os_error() {
                Some(1056) => return Ok(()), // déjà en cours
                Some(1069) => return Err(msg!("svc.logon")),
                Some(1058) => return Err(msg!("svc.disabled")),
                Some(5) => return Err(msg!("svc.denied")),
                _ => {} // transitoire (arrêt en cours) → on réessaie
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        Err(msg!("svc.start", e = std::io::Error::last_os_error()))
    }

    /// Définit le compte sous lequel tourne le service. Le droit « ouvrir une
    /// session en tant que service » est accordé à part (API LSA).
    ///
    /// Passe par `ChangeServiceConfigW` — déjà lié plus haut — et NON par
    /// `sc config … password=`, qui exposait le mot de passe du compte de
    /// domaine en ligne de commande : visible via `Win32_Process` le temps de
    /// l'exécution, et journalisé en clair par l'audit de création de processus
    /// (événement 4688 avec la ligne de commande activée). Ici le mot de passe
    /// ne quitte jamais la mémoire du processus.
    fn set_account(account: &str, password: &str) -> Result<(), Msg> {
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
            if scm == 0 {
                return Err(msg!("svc.call", f = "OpenSCManager", e = std::io::Error::last_os_error()));
            }
            let name = wide("ASK");
            let svc = OpenServiceW(scm, name.as_ptr(), SERVICE_ALL_ACCESS);
            if svc == 0 {
                let e = msg!("svc.call", f = "OpenService", e = std::io::Error::last_os_error());
                CloseServiceHandle(scm);
                return Err(e);
            }
            let acct = wide(account);
            let pass = wide(password);
            // Seuls le compte et le mot de passe changent : tout le reste est
            // SERVICE_NO_CHANGE / null.
            let ok = ChangeServiceConfigW(
                svc,
                SERVICE_NO_CHANGE,
                SERVICE_NO_CHANGE,
                SERVICE_NO_CHANGE,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                acct.as_ptr(),
                pass.as_ptr(),
                std::ptr::null(),
            );
            let result = if ok == 0 {
                Err(msg!("svc.account", e = std::io::Error::last_os_error()))
            } else {
                Ok(())
            };
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            result
        }
    }

    /// Accorde au compte le droit « Ouvrir une session en tant que service »
    /// (SeServiceLogonRight) via l'API LSA — `sc config` ne le fait pas, d'où le
    /// 1069 « échec d'ouverture de session » sinon. Idempotent.
    fn grant_logon_as_service(account: &str) -> Result<(), Msg> {
        unsafe {
            // Nom → SID.
            let acct = wide(account);
            let mut sid = [0u8; 256];
            let mut sid_len = sid.len() as u32;
            let mut dom = [0u16; 256];
            let mut dom_len = dom.len() as u32;
            let mut use_ = 0u32;
            if LookupAccountNameW(
                std::ptr::null(), acct.as_ptr(), sid.as_mut_ptr(), &mut sid_len,
                dom.as_mut_ptr(), &mut dom_len, &mut use_,
            ) == 0
            {
                return Err(msg!("svc.account_missing", account = account, e = std::io::Error::last_os_error()));
            }
            // Stratégie LSA : POLICY_CREATE_ACCOUNT | POLICY_LOOKUP_NAMES.
            let oa: LsaObjectAttributes = std::mem::zeroed();
            let mut pol: isize = 0;
            let st = LsaOpenPolicy(std::ptr::null(), &oa, 0x0010 | 0x0800, &mut pol);
            if st != 0 {
                return Err(msg!("svc.nt", f = "LsaOpenPolicy", st = format!("{st:#x}")));
            }
            const RIGHT: &str = "SeServiceLogonRight";
            let right = wide(RIGHT);
            let ru = LsaUnicodeString {
                length: (RIGHT.len() * 2) as u16,
                maximum_length: ((RIGHT.len() + 1) * 2) as u16,
                buffer: right.as_ptr(),
            };
            let st = LsaAddAccountRights(pol, sid.as_ptr(), &ru, 1);
            LsaClose(pol);
            if st != 0 {
                return Err(msg!("svc.right", st = format!("{st:#x}")));
            }
            Ok(())
        }
    }

    pub fn install_raw(port: u16, lan: bool, account: &str, password: &str) -> Result<(), Msg> {
        let src = std::env::current_exe().map_err(|e| e.to_string())?;
        let target = target_exe()?;
        let bin = format!(
            "\"{}\" service -p {port}{}",
            target.display(),
            if lan { " --lan" } else { "" }
        );
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
            if scm == 0 {
                return Err(msg!("svc.admin"));
            }
            let name = wide("ASK");
            // Service déjà présent ? On l'arrête d'abord pour libérer l'exe cible.
            let existing = OpenServiceW(scm, name.as_ptr(), SERVICE_ALL_ACCESS);
            if existing != 0 {
                stop_and_wait(existing);
            }
            // Copier l'exe courant vers l'emplacement stable (sauf si c'est déjà lui).
            if src != target {
                if let Err(e) = std::fs::copy(&src, &target) {
                    if existing != 0 {
                        CloseServiceHandle(existing);
                    }
                    CloseServiceHandle(scm);
                    return Err(msg!("svc.copy", p = target.display(), e = e));
                }
            }
            let binw = wide(&bin);
            // Créer ou mettre à jour la config du service (sans démarrer tout de suite).
            let svc = if existing != 0 {
                let ok = ChangeServiceConfigW(
                    existing, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE, binw.as_ptr(),
                    std::ptr::null(), std::ptr::null_mut(), std::ptr::null(), std::ptr::null(),
                    std::ptr::null(), std::ptr::null(),
                );
                if ok == 0 {
                    let e = msg!("svc.call", f = "ChangeServiceConfig", e = std::io::Error::last_os_error());
                    CloseServiceHandle(existing);
                    CloseServiceHandle(scm);
                    return Err(e);
                }
                existing
            } else {
                let display = wide("ASK - Admin Survival Kit");
                let s = CreateServiceW(
                    scm, name.as_ptr(), display.as_ptr(), SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, binw.as_ptr(), std::ptr::null(),
                    std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(),
                );
                if s == 0 {
                    let e = msg!("svc.call", f = "CreateService", e = std::io::Error::last_os_error());
                    CloseServiceHandle(scm);
                    return Err(e);
                }
                s
            };
            // Compte de service : indispensable pour interroger les autres DC à distance
            // (LocalSystem = compte machine, sans droits sur les autres DC). Vide = LocalSystem.
            // Compte de service : indispensable pour interroger les autres DC à distance
            // (LocalSystem = compte machine, sans droits sur les autres DC). Vide = LocalSystem.
            // 1) accorder le droit d'ouverture de session en tant que service (LSA),
            // 2) poser le compte sur le service.
            let mut result = Ok(());
            if !account.is_empty() {
                result = grant_logon_as_service(account).and_then(|_| set_account(account, password));
            }
            // Démarrer (remonte une éventuelle erreur d'ouverture de session).
            if result.is_ok() {
                result = start_service(svc);
            }
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            result
        }
    }

    /// Redémarrage contrôlé après une mise à jour (voir [`super::restart_after_update`]).
    pub fn restart_checked(check: &dyn Fn() -> bool, restore: &dyn Fn() -> bool) -> Result<(), Msg> {
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            if scm == 0 {
                return Err(msg!("svc.call", f = "OpenSCManager", e = std::io::Error::last_os_error()));
            }
            let name = wide("ASK");
            let svc = OpenServiceW(scm, name.as_ptr(), SERVICE_ALL_ACCESS);
            if svc == 0 {
                let e = std::io::Error::last_os_error();
                CloseServiceHandle(scm);
                return Err(msg!("svc.missing", e = e));
            }
            stop_and_wait(svc);
            let mut r = start_service(svc);
            if r.is_ok() {
                let mut up = false;
                for _ in 0..60 {
                    std::thread::sleep(Duration::from_millis(500));
                    let mut st: ServiceStatus = std::mem::zeroed();
                    if QueryServiceStatus(svc, &mut st) == 0 || st.current_state == SERVICE_STOPPED {
                        break;
                    }
                    if st.current_state == SERVICE_RUNNING && check() {
                        up = true;
                        break;
                    }
                }
                if !up {
                    r = Err(msg!("svc.no_answer"));
                }
            }
            if let Err(e) = r {
                stop_and_wait(svc);
                let restored = restore();
                let _ = start_service(svc);
                r = Err(if restored { msg!("svc.restored", e = e) } else { msg!("svc.not_restored", e = e) });
            }
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            r
        }
    }

    /// État du service ASK (code, voir [`super::Status`]).
    pub fn status() -> &'static str {
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            if scm == 0 {
                return "unknown";
            }
            let name = wide("ASK");
            let svc = OpenServiceW(scm, name.as_ptr(), SERVICE_QUERY_STATUS);
            if svc == 0 {
                CloseServiceHandle(scm);
                return "missing";
            }
            let mut st: ServiceStatus = std::mem::zeroed();
            let ok = QueryServiceStatus(svc, &mut st);
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if ok == 0 {
                return "unknown";
            }
            match st.current_state {
                SERVICE_RUNNING => "running",
                SERVICE_STOPPED => "stopped",
                SERVICE_START_PENDING => "starting",
                SERVICE_STOP_PENDING => "stopping",
                _ => "other",
            }
        }
    }

    pub fn uninstall_raw() -> Result<(), Msg> {
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
            if scm == 0 {
                return Err(msg!("svc.admin"));
            }
            let name = wide("ASK");
            let svc = OpenServiceW(scm, name.as_ptr(), SERVICE_ALL_ACCESS);
            if svc == 0 {
                let err = std::io::Error::last_os_error();
                CloseServiceHandle(scm);
                return Err(msg!("svc.missing", e = err));
            }
            let mut st: ServiceStatus = std::mem::zeroed();
            ControlService(svc, SERVICE_CONTROL_STOP, &mut st); // arrêt best-effort
            let deleted = DeleteService(svc);
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if deleted == 0 {
                return Err(msg!("svc.call", f = "DeleteService", e = std::io::Error::last_os_error()));
            }
        }
        Ok(())
    }
}
