// SPDX-License-Identifier: AGPL-3.0-or-later
//! Exécution de processus externes : JAMAIS de shell, arguments séparés,
//! délai maximal systématique, sortie bornée.
//!
//! Les scripts PowerShell sont des CONSTANTES ; les valeurs variables leur
//! parviennent par des variables d'environnement (`$env:ASK_…`), jamais par
//! concaténation dans le texte du script.

use crate::stream::Sink;
use crate::{Error, Result};
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Taille maximale conservée de stdout/stderr (16 Mio).
const MAX_OUTPUT: usize = 16 * 1024 * 1024;

#[derive(Debug, Default)]
pub struct Output {
    pub status: Option<i32>,
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Output {
    pub fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

fn reader<R: Read + Send + 'static>(mut r: R) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if out.len() < MAX_OUTPUT {
                        out.extend_from_slice(&buf[..n.min(MAX_OUTPUT - out.len())]);
                    }
                }
            }
        }
        out
    })
}

fn spawn(cmd: &mut Command) -> Result<Child> {
    let prog = cmd.get_program().to_string_lossy().into_owned();
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    hide_window(cmd);
    cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::not_found(format!("{prog} : commande introuvable"))
        } else {
            Error::failed(format!("{prog} : {e}"))
        }
    })
}

#[cfg(windows)]
fn hide_window(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}
#[cfg(not(windows))]
fn hide_window(_cmd: &mut Command) {}

fn wait_deadline(child: &mut Child, deadline: Instant) -> Result<std::process::ExitStatus> {
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return Ok(st),
            Ok(None) => {}
            Err(e) => return Err(Error::failed(e.to_string())),
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::timeout("délai d'exécution dépassé (processus arrêté)"));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Lance `prog args…` avec `env`, attend au plus `timeout`.
pub fn run(prog: &str, args: &[&str], env: &[(&str, &str)], timeout: Duration) -> Result<Output> {
    let mut cmd = Command::new(prog);
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    run_cmd(&mut cmd, timeout)
}

pub fn run_cmd(cmd: &mut Command, timeout: Duration) -> Result<Output> {
    let mut child = spawn(cmd)?;
    let out_h = child.stdout.take().map(reader);
    let err_h = child.stderr.take().map(reader);
    let st = wait_deadline(&mut child, Instant::now() + timeout);
    let stdout = out_h.and_then(|h| h.join().ok()).unwrap_or_default();
    let stderr = err_h.and_then(|h| h.join().ok()).unwrap_or_default();
    let st = st?;
    Ok(Output { status: st.code(), success: st.success(), stdout, stderr })
}

/// `Ok(stdout)` si succès, sinon `Err(stderr ou stdout)`.
pub fn run_ok(prog: &str, args: &[&str], env: &[(&str, &str)], timeout: Duration) -> Result<String> {
    let o = run(prog, args, env, timeout)?;
    if o.success {
        Ok(o.stdout_lossy())
    } else {
        let e = o.stderr_lossy();
        let e = if e.trim().is_empty() { o.stdout_lossy() } else { e };
        let e = e.trim();
        Err(Error::failed(if e.is_empty() {
            format!("{prog} a échoué (code {})", o.status.unwrap_or(-1))
        } else {
            e.to_string()
        }))
    }
}

/// Décodage d'une ligne de sortie.
#[derive(Clone, Copy)]
pub enum Encoding {
    Utf8,
    /// CP1252 (outils console Windows : repadmin, dcdiag, nltest).
    Cp1252,
}

fn decode(b: &[u8], enc: Encoding) -> String {
    match enc {
        Encoding::Utf8 => String::from_utf8_lossy(b).into_owned(),
        Encoding::Cp1252 => crate::oem::decode(b),
    }
}

/// Lance un processus et pousse chaque ligne (stdout et stderr) dans `sink`.
/// S'arrête et TUE le processus si le client part ou si `timeout` expire.
/// Renvoie le code de sortie.
pub fn stream(cmd: &mut Command, enc: Encoding, timeout: Duration, sink: &mut dyn Sink) -> Result<Option<i32>> {
    let mut child = spawn(cmd)?;
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let mut handles = Vec::new();
    for pipe in [
        child.stdout.take().map(|p| Box::new(p) as Box<dyn Read + Send>),
        child.stderr.take().map(|p| Box::new(p) as Box<dyn Read + Send>),
    ]
    .into_iter()
    .flatten()
    {
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            let mut pipe = pipe;
            let mut acc: Vec<u8> = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match pipe.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        acc.extend_from_slice(&buf[..n]);
                        while let Some(pos) = acc.iter().position(|&b| b == b'\n') {
                            let line: Vec<u8> = acc.drain(..=pos).collect();
                            if tx.send(line).is_err() {
                                return;
                            }
                        }
                        if acc.len() > 64 * 1024 {
                            let line = std::mem::take(&mut acc);
                            if tx.send(line).is_err() {
                                return;
                            }
                        }
                    }
                }
            }
            if !acc.is_empty() {
                let _ = tx.send(acc);
            }
        }));
    }
    drop(tx);
    let deadline = Instant::now() + timeout;
    loop {
        let now = Instant::now();
        if now >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            sink.line("— délai maximal atteint : processus arrêté —");
            return Err(Error::timeout("délai d'exécution dépassé"));
        }
        match rx.recv_timeout((deadline - now).min(Duration::from_millis(500))) {
            Ok(line) => {
                let text = decode(&line, enc);
                if !sink.line(text.trim_end_matches(['\r', '\n'])) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Ok(None);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    for h in handles {
        let _ = h.join();
    }
    let st = wait_deadline(&mut child, deadline)?;
    Ok(st.code())
}

/// Exécute un script PowerShell CONSTANT. Les paramètres passent par
/// l'environnement (`env`) : le script les lit via `$env:NOM`. Sortie forcée
/// en UTF-8. Le script est écrit dans un `.ps1` temporaire (`-File`), ce qui
/// évite toute réinterprétation de la ligne de commande.
pub fn powershell(script: &str, env: &[(&str, &str)], timeout: Duration) -> Result<Output> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "ask-{}-{}-{:x}.ps1",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed),
        crate::net::seed()
    ));
    {
        let mut f = std::fs::File::create(&path).map_err(|e| Error::failed(format!("fichier temporaire : {e}")))?;
        f.write_all(&[0xEF, 0xBB, 0xBF]).ok();
        f.write_all(b"[Console]::OutputEncoding=[System.Text.Encoding]::UTF8\r\n")
            .and_then(|_| f.write_all(script.as_bytes()))
            .map_err(|e| Error::failed(format!("écriture temporaire : {e}")))?;
    }
    let p = path.to_string_lossy().into_owned();
    let r = run(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", &p],
        env,
        timeout,
    );
    let _ = std::fs::remove_file(&path);
    r
}

/// Comme [`powershell`], `Ok(stdout)` si succès sinon `Err(stderr)`.
pub fn powershell_ok(script: &str, env: &[(&str, &str)], timeout: Duration) -> Result<String> {
    let o = powershell(script, env, timeout)?;
    if o.success {
        Ok(o.stdout_lossy())
    } else {
        let e = o.stderr_lossy();
        let e = if e.trim().is_empty() { o.stdout_lossy() } else { e };
        Err(Error::failed(e.trim().to_string()))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::stream::Collect;

    #[test]
    fn run_and_timeout() {
        let o = run("sh", &["-c", "printf 'a\\nb'; exit 3"], &[], Duration::from_secs(5)).unwrap();
        assert_eq!(o.stdout, b"a\nb");
        assert_eq!(o.status, Some(3));
        let e = run("sleep", &["5"], &[], Duration::from_millis(200)).unwrap_err();
        assert_eq!(e.kind, crate::ErrorKind::Timeout);
        assert_eq!(run("ask-n-existe-pas", &[], &[], Duration::from_secs(1)).unwrap_err().kind, crate::ErrorKind::NotFound);
    }

    #[test]
    fn env_not_args() {
        // La valeur hostile reste une donnée : elle n'est jamais interprétée.
        let o = run("sh", &["-c", "printf %s \"$ASK_X\""], &[("ASK_X", "$(echo pwned);x")], Duration::from_secs(5)).unwrap();
        assert_eq!(o.stdout_lossy(), "$(echo pwned);x");
    }

    #[test]
    fn stream_lines_and_stop() {
        let mut c = Collect::default();
        let code = stream(Command::new("sh").args(["-c", "echo un; echo deux"]), Encoding::Utf8, Duration::from_secs(5), &mut c).unwrap();
        assert_eq!(code, Some(0));
        let texts: Vec<String> = c.0.iter().map(|(_, v)| v["text"].as_str().unwrap().to_string()).collect();
        assert_eq!(texts, vec!["un", "deux"]);
        // Client parti dès la première ligne : le processus est tué rapidement.
        let t = Instant::now();
        let mut stop = |_: &str, _: serde_json::Value| false;
        let r = stream(Command::new("sh").args(["-c", "echo x; sleep 10"]), Encoding::Utf8, Duration::from_secs(20), &mut stop).unwrap();
        assert_eq!(r, None);
        assert!(t.elapsed() < Duration::from_secs(5));
    }
}
