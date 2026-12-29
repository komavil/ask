// SPDX-License-Identifier: AGPL-3.0-or-later
//! Embarque le dossier `ui/` (racine du dépôt) dans l'exécutable : génère une
//! table `(chemin, octets)` lue par `src/assets.rs`. Fichiers cachés ignorés.
//! Cible Windows : ajoute l'icône (`docs/logo/ask.ico`) et la VERSIONINFO à `ask.exe`
//! (ressource compilée par `llvm-rc`, ou `rc.exe` du SDK, puis liée par `lld-link` / `link.exe`).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let p = e.path();
        if p.is_dir() {
            walk(root, &p, out);
        } else if let Ok(rel) = p.strip_prefix(root) {
            let rel = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/");
            out.push((rel, p));
        }
    }
}

/// Ressources Windows (icône + version) : `.rc` généré dans OUT_DIR, compilé en `.res`, lié aux
/// exécutables. Compilateur : `$ASK_RC`, sinon `llvm-rc`, sinon `rc.exe` (PATH). Sans compilateur de
/// ressources, avertissement de cargo et exécutable sans icône (le build ne s'arrête pas).
fn windows_resource(manifest: &Path) {
    if !std::env::var("TARGET").unwrap_or_default().contains("windows") {
        return;
    }
    let ico = manifest.join("..").join("..").join("docs").join("logo").join("ask.ico");
    println!("cargo:rerun-if-changed={}", ico.display());
    println!("cargo:rerun-if-env-changed=ASK_RC");
    let ico = match ico.canonicalize() {
        Ok(p) => p,
        Err(e) => {
            println!("cargo:warning=docs/logo/ask.ico introuvable ({e}) : ask.exe sans icône");
            return;
        }
    };
    let v = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let mut n: Vec<u16> = v.split(|c: char| !c.is_ascii_digit()).filter_map(|x| x.parse().ok()).collect();
    n.resize(4, 0);
    let num = format!("{},{},{},{}", n[0], n[1], n[2], n[3]);
    let ico_rc = ico.display().to_string().replace('\\', "\\\\");
    let rc = format!(
        // ASCII seulement : llvm-rc sans préprocesseur ignore « #pragma code_page ».
        r#"1 ICON "{ico_rc}"
1 VERSIONINFO
FILEVERSION {num}
PRODUCTVERSION {num}
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040c04b0"
    BEGIN
      VALUE "CompanyName", "ASK"
      VALUE "FileDescription", "ASK - Admin Survival Kit"
      VALUE "FileVersion", "{v}"
      VALUE "InternalName", "ask.exe"
      VALUE "LegalCopyright", "Gregory Roche et Claude Code, AGPL-3.0-or-later"
      VALUE "OriginalFilename", "ask.exe"
      VALUE "ProductName", "ASK"
      VALUE "ProductVersion", "{v}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x040c, 1200
  END
END
"#
    );
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let rc_path = out.join("ask.rc");
    std::fs::write(&rc_path, rc).expect("écriture ask.rc");
    let res = out.join("ask.res");
    let candidates: Vec<String> = match std::env::var("ASK_RC") {
        Ok(c) if !c.is_empty() => vec![c],
        _ => vec!["llvm-rc".into(), "rc.exe".into()],
    };
    let mut errors = Vec::new();
    for cmd in &candidates {
        let mut c = std::process::Command::new(cmd);
        c.arg("/nologo").arg("/fo").arg(&res);
        if cmd.contains("llvm-rc") {
            // Pas d'#include dans ask.rc : inutile d'exiger clang pour le préprocesseur.
            c.arg("/no-preprocess");
        }
        match c.arg(&rc_path).status() {
            Ok(s) if s.success() => {
                println!("cargo:rustc-link-arg-bins={}", res.display());
                return;
            }
            r => errors.push(format!("{cmd} : {r:?}")),
        }
    }
    println!("cargo:warning=ressources Windows non compilées ({}) : ask.exe sans icône ni version", errors.join(" ; "));
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    windows_resource(&manifest);
    let ui = manifest.join("..").join("..").join("ui");
    println!("cargo:rerun-if-changed={}", ui.display());
    let mut files = Vec::new();
    walk(&ui, &ui, &mut files);
    let mut code = String::from("pub static FILES: &[(&str, &[u8])] = &[\n");
    for (rel, path) in &files {
        println!("cargo:rerun-if-changed={}", path.display());
        let abs = path.canonicalize().unwrap_or_else(|_| path.clone());
        let _ = writeln!(code, "    ({rel:?}, include_bytes!({:?})),", abs.display().to_string());
    }
    code.push_str("];\n");
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR")).join("ui_assets.rs");
    std::fs::write(out, code).expect("écriture ui_assets.rs");
}
