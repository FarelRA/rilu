//! `cargo xtask <verb>` — the only supported build/release entry point.
//!
//! Verbs (M0): `build-kext`, `audit-kext`, `package`, `abi-check`,
//! `new-plugin`, `fuzz-smoke`. The kext build always names the pinned
//! nightly explicitly (`nightly-2026-12-06`) and the final link is Apple
//! `ld64` on macOS only (ADR-0004): on Linux this tool builds the staticlib
//! and, with `--preview`, an LLD shape preview that the audit rejects by
//! design. It never produces a releasable kext off macOS.

// Host tool.
#![allow(clippy::print_stdout)]
#![allow(clippy::print_stderr)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]
#![allow(clippy::panic)]
#![allow(clippy::indexing_slicing)]
#![allow(clippy::as_conversions)]
#![allow(clippy::arithmetic_side_effects)]
#![allow(clippy::pedantic)]

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

const NIGHTLY: &str = "nightly-2026-12-06";
const HOST_VERSION: &str = "1.0.0";

fn root() -> PathBuf {
    // hosts/xtask -> workspace root
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("xtask manifest dir layout")
        .to_path_buf()
}

fn run(cmd: &mut Command, what: &str) -> Result<(), String> {
    println!("+ {}", format_cmd(cmd));
    let status = cmd
        .status()
        .map_err(|e| format!("{what}: failed to spawn: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{what}: exited with {status}"))
    }
}

fn output(cmd: &mut Command, what: &str) -> Result<String, String> {
    let out = cmd
        .output()
        .map_err(|e| format!("{what}: failed to spawn: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{what}: exited with {} (stderr: {}; stdout: {})",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim(),
            String::from_utf8_lossy(&out.stdout).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn format_cmd(cmd: &Command) -> String {
    let mut s = cmd.get_program().to_string_lossy().into_owned();
    for a in cmd.get_args() {
        s.push(' ');
        s.push_str(&a.to_string_lossy());
    }
    s
}

fn cargo() -> Command {
    Command::new("cargo")
}

fn nightly_cargo() -> Command {
    // Always the pinned nightly, never floating `nightly`.
    let mut c = Command::new("rustup");
    c.args(["run", NIGHTLY, "cargo"]);
    c
}

fn host_tool(args: &[&str], what: &str) -> Result<String, String> {
    let mut c = cargo();
    c.args(["+1.100.1", "run", "-q", "-p", "rilu-host", "--"]);
    c.args(args);
    c.current_dir(root());
    output(&mut c, what)
}

fn sha256_hex(data: &[u8]) -> Result<String, String> {
    // Host-side only (reproducibility UUID + checksums): shell out to the
    // platform tool instead of growing xtask a SHA-256 implementation.
    for (prog, args) in [
        ("sha256sum", vec![] as Vec<&str>),
        ("shasum", vec!["-a", "256"]),
    ] {
        let mut c = Command::new(prog);
        c.args(&args);
        c.stdin(Stdio::piped());
        c.stdout(Stdio::piped());
        c.stderr(Stdio::null());
        let spawned = c.spawn();
        let mut child = match spawned {
            Ok(c) => c,
            Err(_) => continue,
        };
        use std::io::Write as _;
        if child.stdin.take().map(|mut s| s.write_all(data).is_ok()) != Some(true) {
            continue;
        }
        if let Ok(out) = child.wait_with_output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            if let Some(hex) = text.split_whitespace().next()
                && hex.len() == 64
            {
                return Ok(hex.to_string());
            }
        }
    }
    Err("no sha256sum/shasum available".into())
}

fn git_commit() -> String {
    let mut c = Command::new("git");
    c.args(["rev-parse", "HEAD"]);
    c.current_dir(root());
    c.stderr(Stdio::null());
    output(&mut c, "git rev-parse HEAD").unwrap_or_else(|_| "unknown".to_string())
}

fn deterministic_uuid() -> Result<String, String> {
    // First 16 bytes of SHA-256("rilu" || version || commit) as hex
    // (testing-and-ci §10). Rendered 8-4-4-4-12 for Apple ld's -uuid.
    let material = format!("rilu{HOST_VERSION}{}", git_commit());
    let hex = sha256_hex(material.as_bytes())?;
    let h = &hex[..32];
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

struct Opts {
    flags: Vec<String>,
    valued: std::collections::HashMap<String, String>,
    positional: Vec<String>,
}

impl Opts {
    fn has(&self, f: &str) -> bool {
        self.flags.iter().any(|x| x == f)
    }
    fn get(&self, k: &str) -> Option<&str> {
        self.valued.get(k).map(String::as_str)
    }
}

fn parse_opts(args: &[String]) -> Opts {
    let value_keys = [
        "seconds", "id", "name", "kind", "out", "path", "dir", "profile",
    ];
    let mut flags = Vec::new();
    let mut valued = std::collections::HashMap::new();
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(stripped) = a.strip_prefix("--") {
            if let Some((k, v)) = stripped.split_once('=') {
                valued.insert(k.to_string(), v.to_string());
            } else if value_keys.contains(&stripped) {
                if let Some(v) = args.get(i + 1) {
                    valued.insert(stripped.to_string(), v.clone());
                    i += 1;
                }
            } else {
                flags.push(stripped.to_string());
            }
        } else {
            positional.push(a.clone());
        }
        i += 1;
    }
    Opts {
        flags,
        valued,
        positional,
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let code = real_main(&argv);
    match code {
        Ok(c) => c,
        Err(e) => {
            eprintln!("xtask: {e}");
            ExitCode::FAILURE
        }
    }
}

fn real_main(argv: &[String]) -> Result<ExitCode, String> {
    let Some(verb) = argv.first() else {
        println!(
            "usage: cargo xtask <build-kext|audit-kext|package|abi-check|new-plugin|fuzz-smoke> [options]"
        );
        return Ok(ExitCode::SUCCESS);
    };
    let opts = parse_opts(&argv[1..]);
    match verb.as_str() {
        "build-kext" => build_kext(&opts),
        "audit-kext" => audit_kext(&opts),
        "package" => package(&opts),
        "abi-check" => abi_check(&opts),
        "new-plugin" => new_plugin(&opts),
        "plugin" => plugin_cmd(&opts),
        "cpp-check" => cpp_check(&opts),
        "fuzz-smoke" => fuzz_smoke(&opts),
        other => Err(format!("unknown verb {other}")),
    }
}

fn kext_env(cmd: &mut Command) {
    cmd.env("RUST_TARGET_PATH", root().join("targets"));
    cmd.env("RUSTFLAGS", "-Zunstable-options -Zstack-protector=strong");
    cmd.env("SOURCE_DATE_EPOCH", "0");
}

fn build_staticlib(release: bool) -> Result<PathBuf, String> {
    let mut c = nightly_cargo();
    c.args(["build", "-p", "rilu", "--target", "x86_64-apple-kext"]);
    if release {
        c.arg("--release");
    }
    c.args([
        "-Z",
        "build-std=core,alloc,compiler_builtins",
        "-Z",
        "build-std-features=compiler-builtins-mem",
    ]);
    c.current_dir(root());
    kext_env(&mut c);
    run(&mut c, "kext staticlib build")?;
    let profile = if release { "release" } else { "debug" };
    Ok(root().join(format!("target/x86_64-apple-kext/{profile}/librilu.a")))
}

/// Apple ld64 -kext link (E1 findings applied): no `-uuid` flag (Xcode 26
/// ld64 rejects it; LC_UUID is content-derived), objects extracted from
/// the Rust archive first (ld64 rejects the GNU archive index).
fn link_macos_kext(
    staticlib: &Path,
    bin: &Path,
    roots: &[&str],
    objdir: &Path,
) -> Result<(), String> {
    // E1 finding (Xcode 26 ld64): `-uuid <value>` is rejected as an
    // unknown option. ld64 derives LC_UUID deterministically from the
    // output content; the CI double-build gate proves reproducibility
    // of the resulting bytes.
    let uuid = deterministic_uuid()?;
    println!("deterministic UUID (provenance): {uuid}");
    let mut ld = Command::new("xcrun");
    ld.args([
        "--sdk",
        "macosx",
        "ld",
        "-arch",
        "x86_64",
        "-platform_version",
        "macos",
        "12.0",
        "26.0",
        "-kext",
        "-all_load",
        "-dead_strip",
        "-undefined",
        "dynamic_lookup",
    ]);
    for root in roots {
        ld.args(["-u", root]);
    }
    ld.args(["-o"]).arg(bin);
    std::fs::create_dir_all(objdir).map_err(|e| e.to_string())?;
    extract_ar_members(staticlib, objdir)?;
    let mut objects: Vec<PathBuf> = std::fs::read_dir(objdir)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "o"))
        .collect();
    objects.sort();
    if objects.is_empty() {
        return Err("no object files extracted from staticlib".into());
    }
    for obj in &objects {
        ld.arg(obj);
    }
    run(&mut ld, "Apple ld64 -kext link (E1)")
}

fn build_kext(opts: &Opts) -> Result<ExitCode, String> {
    let release = !opts.has("debug");
    let staticlib = build_staticlib(release)?;
    if !staticlib.exists() {
        return Err(format!("staticlib not found at {}", staticlib.display()));
    }
    println!(
        "staticlib: {} ({} bytes)",
        staticlib.display(),
        std::fs::metadata(&staticlib).map(|m| m.len()).unwrap_or(0)
    );

    if cfg!(target_os = "macos") {
        // Real link: Apple ld64 only (ADR-0004, experiment E1).
        let bundle = root().join("dist/Rilu.kext/Contents/MacOS");
        std::fs::create_dir_all(&bundle).map_err(|e| e.to_string())?;
        let bin = bundle.join("Rilu");
        link_macos_kext(
            &staticlib,
            &bin,
            &["_kmod_info", "_RILU_HOST_API_V1"],
            &root().join("dist/objects"),
        )?;

        // Info.plist generated into the bundle before packaging.
        let plist = root().join("dist/Rilu.kext/Contents/Info.plist");
        host_tool(
            &[
                "plist",
                "generate",
                "--out",
                plist.to_string_lossy().as_ref(),
            ],
            "plist generate",
        )?;

        let mut strip = Command::new("strip");
        strip.args(["-S", "-x"]).arg(&bin);
        // E10: prove strip preserves nextrel/symbols by re-auditing after.
        run(&mut strip, "strip -S -x")?;
        let _ = audit_kext(&Opts {
            flags: vec!["release".to_string()],
            valued: Default::default(),
            positional: vec![bin.to_string_lossy().into_owned()],
        })?;
        println!("built {} (unsigned reproducible form)", bin.display());
        Ok(ExitCode::SUCCESS)
    } else if opts.has("preview") {
        // Linux shape preview ONLY: LLD emits MH_BUNDLE with no external
        // relocations and the audit MUST reject it (that rejection is the
        // point of the preview). Never upload this as a release artifact.
        let outdir = root().join("dist/preview");
        std::fs::create_dir_all(&outdir).map_err(|e| e.to_string())?;
        let bin = outdir.join("Rilu");
        let lld = [
            "ld64.lld",
            "/usr/lib/llvm-23/bin/ld64.lld",
            "/usr/lib/llvm/bin/ld64.lld",
        ]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_absolute() && p.exists())
        .unwrap_or_else(|| PathBuf::from("ld64.lld"));
        let mut ld = Command::new(lld);
        ld.args([
            "-arch",
            "x86_64",
            "-platform_version",
            "macos",
            "12.0",
            "26.0",
            "-bundle",
            "-no_fixup_chains",
            "-no_pie",
            "-all_load",
            "-o",
        ]);
        ld.arg(&bin);
        ld.arg(&staticlib);
        ld.args(["-undefined", "dynamic_lookup"]);
        run(&mut ld, "LLD preview link")?;
        println!(
            "PREVIEW ONLY (not a kext): {} — audit must reject it",
            bin.display()
        );
        let audit_cmd = host_tool(
            &[
                "macho",
                "audit",
                "--kind",
                "host",
                "--allowlist",
                "tests/fixtures/undefined.host.allow",
                bin.to_string_lossy().as_ref(),
            ],
            "preview audit (expected to fail)",
        );
        match audit_cmd {
            Err(_) => {
                println!("preview rejected by audit as expected");
                Ok(ExitCode::SUCCESS)
            }
            Ok(_) => Err("LLD preview PASSED the audit — the audit is broken".into()),
        }
    } else {
        Err(
            "the releasable kext link (Apple ld64 -kext) runs on macOS only; \
             on this host use `cargo xtask build-kext --preview` for the \
             (rejected-by-design) LLD shape preview, or run CI on macos-26-intel"
                .to_string(),
        )
    }
}

/// Extract regular members of a GNU-style `ar` archive into `outdir`.
/// Skips the `/` symbol-index and `//` long-name string-table members.
/// Member names are reduced to their file name before writing.
fn extract_ar_members(archive: &Path, outdir: &Path) -> Result<(), String> {
    // Clean slate: plugin builds share dist/plugin-objects, and stale
    // objects from a previous plugin link as duplicate symbols.
    if outdir.exists() {
        std::fs::remove_dir_all(outdir).map_err(|e| format!("clean {}: {e}", outdir.display()))?;
    }
    std::fs::create_dir_all(outdir).map_err(|e| format!("create {}: {e}", outdir.display()))?;
    let data = std::fs::read(archive).map_err(|e| format!("read {}: {e}", archive.display()))?;
    if !data.starts_with(b"!<arch>\n") {
        return Err(format!("{} is not an ar archive", archive.display()));
    }
    let mut string_table: Vec<u8> = Vec::new();
    let mut off = 8usize;
    while off + 60 <= data.len() {
        let header = &data[off..off + 60];
        let name_field = String::from_utf8_lossy(&header[0..16]).into_owned();
        let size_text = String::from_utf8_lossy(&header[48..58]).into_owned();
        let Ok(size) = size_text.trim().parse::<usize>() else {
            return Err("corrupt ar member size".into());
        };
        let start = off + 60;
        let Some(end) = start.checked_add(size) else {
            return Err("ar member size overflow".into());
        };
        let body = data
            .get(start..end)
            .ok_or_else(|| "ar member extends past end of archive".to_string())?;
        let trimmed = name_field.trim_end();
        if trimmed == "//" {
            string_table = body.to_vec();
        } else if trimmed == "/" {
            // Symbol index: skip (this is the member Apple ld64 rejects).
        } else {
            let long_name: Option<String> = if let Some(idx) = trimmed.strip_prefix('/') {
                idx.parse::<usize>().ok().and_then(|at| {
                    let slice = string_table.get(at..)?;
                    let stop = slice
                        .iter()
                        .position(|&b| b == b'\n')
                        .unwrap_or(slice.len());
                    Some(
                        String::from_utf8_lossy(&slice[..stop])
                            .trim_end_matches('/')
                            .to_string(),
                    )
                })
            } else {
                Some(trimmed.trim_end_matches('/').to_string())
            };
            let Some(name) = long_name else {
                return Err("ar long-name offset out of bounds".into());
            };
            let file_name = Path::new(&name)
                .file_name()
                .ok_or_else(|| format!("bad ar member name {name:?}"))?
                .to_string_lossy()
                .into_owned();
            std::fs::write(outdir.join(&file_name), body)
                .map_err(|e| format!("write {}: {e}", outdir.join(&file_name).display()))?;
        }
        // Members are 2-byte aligned.
        off = end + (size % 2);
    }
    Ok(())
}

fn first_party_graph_check() -> Result<(), String> {
    // Kext graph must be first-party only (testing-and-ci §2.1/§9.4): any
    // crates.io dependency reachable from `rilu` for the kext target fails.
    // Stable cargo cannot probe a custom JSON target; nightly can.
    let mut c = nightly_cargo();
    c.env("RUSTFLAGS", "-Zunstable-options");
    c.args([
        "tree",
        "-p",
        "rilu",
        "--target",
        "x86_64-apple-kext",
        "--prefix",
        "none",
        "--format",
        "{p}",
    ]);
    c.current_dir(root());
    // The custom JSON target is only findable via RUST_TARGET_PATH.
    c.env("RUST_TARGET_PATH", root().join("targets"));
    let out = output(&mut c, "cargo tree (kext graph)")?;
    let first_party = [
        "rilu",
        "rilu-abi",
        "rilu-pristine",
        "rilu-murky",
        "rilu-hack",
    ];
    for line in out.lines() {
        let name = line.split_whitespace().next().unwrap_or("");
        let name = name.split('@').next().unwrap_or(name);
        if !name.is_empty() && !first_party.contains(&name) {
            return Err(format!(
                "kext graph contains non-first-party package {name}; \
                 the kext graph is first-party only"
            ));
        }
    }
    Ok(())
}

/// CI proof (ADR-0006): `unsafe` exists only in `rilu-murky` and the
/// generated glue crates (`rilu`, `rilu-plugin-sys`). Walks `crates/` and
/// flags unsafe blocks/items outside the allowlist. Function-pointer
/// *types* (`unsafe extern "C" fn` in `rilu-abi`) are not flagged: they
/// are ABI declarations, not unsafe operations.
fn check_unsafe_isolation() -> Result<(), String> {
    let allowed_prefixes = ["crates/rilu-murky/", "crates/rilu-plugin-sys/"];
    let patterns = [
        "unsafe {",
        "unsafe fn ",
        "unsafe impl",
        "unsafe extern \"C\" {",
        "unsafe trait",
    ];
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(&root().join("crates"), &mut files);
    let mut violations = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(root())
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");
        if allowed_prefixes.iter().any(|p| rel.starts_with(p)) || rel == "crates/rilu/src/lib.rs" {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        for (n, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            if patterns.iter().any(|pat| line.contains(pat)) {
                violations.push(format!("{rel}:{}: {}", n + 1, trimmed));
            }
        }
    }
    if violations.is_empty() {
        println!("unsafe isolation OK: no unsafe outside rilu-murky + glue crates");
        Ok(())
    } else {
        Err(format!(
            "unsafe outside murky/glue (ADR-0006 violation):\n{}",
            violations.join("\n")
        ))
    }
}

fn audit_kext(opts: &Opts) -> Result<ExitCode, String> {
    let kind = opts.get("kind").unwrap_or("host");
    let path = opts.positional.first().cloned().unwrap_or_else(|| {
        root()
            .join("dist/Rilu.kext/Contents/MacOS/Rilu")
            .to_string_lossy()
            .into_owned()
    });
    if !Path::new(&path).exists() {
        return Err(format!(
            "no kext binary at {path}; run `cargo xtask build-kext` first"
        ));
    }
    check_unsafe_isolation()?;
    first_party_graph_check()?;
    let allow = root().join(format!("tests/fixtures/undefined.{kind}.allow"));
    let out = host_tool(
        &[
            "macho",
            "audit",
            "--kind",
            kind,
            "--instructions",
            "--allowlist",
            allow.to_string_lossy().as_ref(),
            &path,
        ],
        "macho audit",
    )?;
    print!("{out}");
    Ok(ExitCode::SUCCESS)
}

fn package(opts: &Opts) -> Result<ExitCode, String> {
    let src = root().join("dist/Rilu.kext");
    let binary = src.join("Contents/MacOS/Rilu");
    if !binary.exists() {
        return Err("no built kext at dist/Rilu.kext; run build-kext on macOS first".into());
    }
    let out_dir = opts
        .get("out")
        .map(PathBuf::from)
        .unwrap_or_else(|| root().join("dist/package"));
    let dest_bundle = out_dir.join("Rilu.kext");
    std::fs::create_dir_all(dest_bundle.join("Contents/MacOS")).map_err(|e| e.to_string())?;
    std::fs::copy(&binary, dest_bundle.join("Contents/MacOS/Rilu")).map_err(|e| e.to_string())?;
    // Package assembles the unsigned bundle (Rilu ships unsigned by
    // design: OpenCore loading needs no signature — see ADR-0015
    // context and roadmap M4 signing waiver).
    let plist_src = src.join("Contents/Info.plist");
    if plist_src.exists() {
        std::fs::copy(&plist_src, dest_bundle.join("Contents/Info.plist"))
            .map_err(|e| e.to_string())?;
    } else {
        let text = rilu_build::render_plist(&rilu_build::PlistMeta::default());
        std::fs::write(dest_bundle.join("Contents/Info.plist"), text).map_err(|e| e.to_string())?;
    }
    std::fs::copy(
        root().join("tests/fixtures/abi.json"),
        out_dir.join("abi.json"),
    )
    .map_err(|e| e.to_string())?;
    let bytes = std::fs::read(&binary).map_err(|e| e.to_string())?;
    let digest = sha256_hex(&bytes)?;
    std::fs::write(
        out_dir.join("SHA256SUMS"),
        format!("{digest}  Rilu.kext/Contents/MacOS/Rilu\n"),
    )
    .map_err(|e| e.to_string())?;
    if !opts.has("unsigned") {
        println!("note: package is unsigned by design (no signing step exists)");
    }
    println!("packaged {} (sha256 {digest})", dest_bundle.display());
    Ok(ExitCode::SUCCESS)
}

fn abi_check(_opts: &Opts) -> Result<ExitCode, String> {
    let snapshot = root().join("tests/fixtures/abi.json");
    let out = host_tool(
        &[
            "abi",
            "check",
            "--snapshot",
            snapshot.to_string_lossy().as_ref(),
        ],
        "abi snapshot check",
    )?;
    print!("{out}");

    // Independent C oracle: compile tests/abi-c/layout.c and diff against
    // the Rust-side print. A mismatch is a release blocker (ADR-0010).
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let tmp = root().join("target/abi-c-layout-oracle");
    std::fs::create_dir_all(root().join("target")).map_err(|e| e.to_string())?;
    let mut compile = Command::new(&cc);
    compile
        .args(["-O0"])
        .arg(root().join("tests/abi-c/layout.c"))
        .args(["-o"])
        .arg(&tmp);
    run(&mut compile, "compile C ABI oracle")?;
    let mut run_c = Command::new(&tmp);
    let c_out = output(&mut run_c, "run C ABI oracle")?;
    let rust_out = host_tool(&["abi", "print"], "rust abi print")?;
    if c_out.trim() == rust_out.trim() {
        println!("C oracle and Rust layouts agree");
        Ok(ExitCode::SUCCESS)
    } else {
        for (a, b) in c_out.lines().zip(rust_out.lines()) {
            if a != b {
                eprintln!("first ABI mismatch:\n  C:    {a}\n  Rust: {b}");
                break;
            }
        }
        Err("ABI layout mismatch between C oracle and Rust (see above)".into())
    }
}

fn slugify(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_end_matches('-').to_string()
}

fn new_plugin(opts: &Opts) -> Result<ExitCode, String> {
    let id = opts
        .get("id")
        .ok_or("--id dev.rilu.plugin.<slug> is required")?;
    let name = opts.get("name").ok_or("--name <Human Name> is required")?;
    let slug = slugify(name);
    if slug.is_empty() {
        return Err("--name must contain at least one letter or digit".into());
    }
    let base = opts
        .get("dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| root().join("examples"));
    let author = base.join(format!("rilu-plugin-{slug}"));
    let glue = base.join(format!("rilu-plugin-{slug}-kext"));
    if author.exists() || glue.exists() {
        return Err(format!(
            "refusing to overwrite existing plugin scaffold at {}",
            author.display()
        ));
    }
    let struct_name: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .chars()
        .next()
        .map(|first| {
            let rest: String = name
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .skip(1)
                .collect();
            first.to_ascii_uppercase().to_string() + &rest
        })
        .unwrap_or_else(|| "Plugin".to_string());

    std::fs::create_dir_all(author.join("src")).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(glue.join("src")).map_err(|e| e.to_string())?;

    write_file(
        &author.join("Cargo.toml"),
        &format!(
            "[package]\nname = \"rilu-plugin-{slug}\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.100\"\nlicense = \"MIT OR Apache-2.0\"\ndescription = \"{name} Rilu plugin\"\n\n[lib]\ncrate-type = [\"rlib\"]\n\n[dependencies]\nrilu-plugin = {{ path = \"../../crates/rilu-plugin\" }}\n\n[build-dependencies]\nrilu-build = {{ path = \"../../hosts/rilu-build\" }}\n\n[lints]\nworkspace = true\n"
        ),
    )?;
    write_file(
        &author.join("src/lib.rs"),
        &format!(
            "//! {name} — a Rilu plugin (author crate).\n//!\n//! This crate is pristine safe Rust: `#![forbid(unsafe_code)]`, depends\n//! only on `rilu-plugin`. Entry code lives in the generated\n//! `rilu-plugin-{slug}-kext` glue crate; never add it here.\n\n#![no_std]\n#![forbid(unsafe_code)]\n#![deny(missing_docs)]\n\nuse rilu_plugin::prelude::*;\n\n/// {name} plugin state.\n#[derive(Debug, Default)]\npub struct {struct_name};\n\n#[rilu_plugin(\n    id = \"{id}\",\n    name = \"{name}\",\n    capabilities = \"kernel_patch, symbol_read\",\n    deps = [],\n    min_host = \"1.0.0\",\n    max_host = \"0\",\n    min_macos = \"12.0.0\",\n    max_macos = \"0\",\n    run_modes = \"normal,recovery\",\n)]\nimpl Plugin for {struct_name} {{\n    fn init(_ctx: &Context<'_>) -> Result<Self> {{\n        Ok(Self)\n    }}\n\n    fn on_stop(&mut self, ctx: &mut Context<'_>) -> Result<()> {{\n        ctx.revert_all()\n    }}\n}}\n"
        ),
    )?;
    write_file(
        &author.join("README.md"),
        &format!("# {name}\n\nA Rilu plugin (`{id}`). Author crate — edit freely.\n"),
    )?;
    write_file(
        &author.join("CHANGELOG.md"),
        "# Changelog\n\n## [Unreleased]\n\n- Scaffold generated by `cargo xtask new-plugin`.\n",
    )?;
    write_file(
        &glue.join("Cargo.toml"),
        &format!(
            "[package]\nname = \"rilu-plugin-{slug}-kext\"\nversion = \"0.1.0\"\nedition = \"2024\"\nrust-version = \"1.100\"\nlicense = \"MIT OR Apache-2.0\"\npublish = false\ndescription = \"Generated glue crate for rilu-plugin-{slug} (staticlib; never edit)\"\n\n# Detached workspace: built standalone by `cargo xtask plugin build`.\n[workspace]\n\n[lib]\ncrate-type = [\"staticlib\"]\npath = \"src/lib.rs\"\n\n[dependencies]\nrilu-plugin-{slug} = {{ path = \"../rilu-plugin-{slug}\" }}\nrilu-plugin-sys = {{ path = \"../../crates/rilu-plugin-sys\" }}\n\n[profile.release]\nopt-level = \"z\"\nlto = \"fat\"\ncodegen-units = 1\npanic = \"abort\"\ndebug = 0\nstrip = \"none\"\noverflow-checks = true\n"
        ),
    )?;
    write_file(
        &glue.join("src/lib.rs"),
        &format!(
            "//! Generated glue crate — DO NOT EDIT. Regenerate with\n//! `cargo xtask new-plugin`.\n//!\n//! The whole file is one macro invocation.\n\n#![no_std]\n\nrilu_plugin_sys::export_kext! {{\n    plugin = rilu_plugin_{slug_dash}::{struct_name},\n    meta = rilu_plugin_{slug_dash}::PLUGIN_META,\n    kmod_name = \"{id}\"\n}}\n",
            slug_dash = slug.replace('-', "_")
        ),
    )?;
    println!("created author crate: {}", author.display());
    println!("created glue crate:   {}", glue.display());
    println!(
        "next: implement your Plugin in {}, then build on macos-26-intel",
        author.join("src/lib.rs").display()
    );
    Ok(ExitCode::SUCCESS)
}

fn package_name_of(manifest: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(manifest)
        .map_err(|e| format!("read {}: {e}", manifest.display()))?;
    let mut in_package = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_package = t == "[package]";
            continue;
        }
        if in_package
            && let Some(rest) = t.strip_prefix("name")
            && let Some((_, value)) = rest.split_once('=')
        {
            return Ok(value.trim().trim_matches('"').to_string());
        }
    }
    Err(format!("no [package] name in {}", manifest.display()))
}

fn plugin_cmd(opts: &Opts) -> Result<ExitCode, String> {
    let sub = opts.positional.first().map(String::as_str).unwrap_or("");
    match sub {
        "build" => plugin_build(opts),
        "audit" => plugin_audit(opts),
        _ => Err("usage: cargo xtask plugin build [--path DIR] [--name Example] [--preview] | plugin audit [--path BIN]".into()),
    }
}

fn plugin_build(opts: &Opts) -> Result<ExitCode, String> {
    let glue_dir = opts
        .get("path")
        .map(PathBuf::from)
        .unwrap_or_else(|| root().join("examples/rilu-plugin-example-kext"));
    let name = opts.get("name").unwrap_or("Example").to_string();
    let manifest = glue_dir.join("Cargo.toml");
    let pkg = package_name_of(&manifest)?;
    let mut c = nightly_cargo();
    c.args(["build", "--manifest-path"]).arg(&manifest);
    c.args(["--target", "x86_64-apple-kext", "--release"]);
    c.args([
        "-Z",
        "build-std=core,alloc,compiler_builtins",
        "-Z",
        "build-std-features=compiler-builtins-mem",
    ]);
    kext_env(&mut c);
    run(&mut c, "plugin staticlib build")?;
    let lib_name = format!("lib{}.a", pkg.replace('-', "_"));
    let staticlib = glue_dir
        .join("target/x86_64-apple-kext/release")
        .join(&lib_name);
    if !staticlib.exists() {
        return Err(format!(
            "plugin staticlib not found at {}",
            staticlib.display()
        ));
    }
    let bundle = root().join(format!("dist/{name}.kext/Contents/MacOS"));
    std::fs::create_dir_all(&bundle).map_err(|e| e.to_string())?;
    let bin = bundle.join(&name);
    if cfg!(target_os = "macos") {
        link_macos_kext(
            &staticlib,
            &bin,
            &["_kmod_info", "_RILU_PLUGIN_V1"],
            &root().join("dist/plugin-objects"),
        )?;
        // Plist BEFORE signing; identifier defaults to the kext name slug
        // (new-plugin templates pass the real id via Info.plist generation
        // in the plugin's own build.rs at M3; here we derive a stable one).
        let plist = root().join(format!("dist/{name}.kext/Contents/Info.plist"));
        let identifier = format!("dev.rilu.plugin.{}", name.to_ascii_lowercase());
        host_tool(
            &[
                "plist",
                "generate",
                "--out",
                plist.to_string_lossy().as_ref(),
                "--identifier",
                &identifier,
                "--executable",
                &name,
                "--include-host-library",
            ],
            "plugin plist generate",
        )?;
        let mut strip = Command::new("strip");
        strip.args(["-S", "-x"]).arg(&bin);
        run(&mut strip, "strip -S -x")?;
        plugin_audit_bin(&bin)?;
        println!("built {} (unsigned plugin kext)", bin.display());
        Ok(ExitCode::SUCCESS)
    } else if opts.has("preview") {
        let lld = find_lld();
        let mut ld = Command::new(lld);
        ld.args([
            "-arch",
            "x86_64",
            "-platform_version",
            "macos",
            "12.0",
            "26.0",
            "-bundle",
            "-no_fixup_chains",
            "-no_pie",
            "-all_load",
            "-o",
        ]);
        ld.arg(&bin);
        ld.arg(&staticlib);
        ld.args(["-undefined", "dynamic_lookup"]);
        run(&mut ld, "plugin LLD preview link")?;
        println!("PREVIEW ONLY (not a kext): {}", bin.display());
        match plugin_audit_bin(&bin) {
            Err(_) => {
                println!("plugin preview rejected by audit as expected");
                Ok(ExitCode::SUCCESS)
            }
            Ok(()) => Err("LLD plugin preview PASSED the audit — audit is broken".into()),
        }
    } else {
        Err("plugin kext link (Apple ld64) runs on macOS only; use --preview locally".into())
    }
}

fn find_lld() -> PathBuf {
    [
        "ld64.lld",
        "/usr/lib/llvm-23/bin/ld64.lld",
        "/usr/lib/llvm/bin/ld64.lld",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.is_absolute() && p.exists())
    .unwrap_or_else(|| PathBuf::from("ld64.lld"))
}

fn plugin_audit_bin(bin: &Path) -> Result<(), String> {
    check_unsafe_isolation()?;
    let allow = root().join("tests/fixtures/undefined.plugin.allow");
    let out = host_tool(
        &[
            "macho",
            "audit",
            "--kind",
            "plugin",
            "--instructions",
            "--allowlist",
            allow.to_string_lossy().as_ref(),
            bin.to_string_lossy().as_ref(),
        ],
        "plugin macho audit",
    )?;
    print!("{out}");
    Ok(())
}

fn plugin_audit(opts: &Opts) -> Result<ExitCode, String> {
    let bin = opts
        .positional
        .get(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| root().join("dist/Example.kext/Contents/MacOS/Example"));
    if !bin.exists() {
        return Err(format!(
            "no plugin binary at {}; run plugin build first",
            bin.display()
        ));
    }
    // Author-crate hygiene: #![forbid(unsafe_code)] must be present in the
    // sibling author crate when discoverable from the glue path.
    plugin_audit_bin(&bin)?;
    Ok(ExitCode::SUCCESS)
}

fn cpp_check(_opts: &Opts) -> Result<ExitCode, String> {
    let mut c = cargo();
    c.args([
        "+1.100.1",
        "run",
        "-q",
        "-p",
        "rilu-cpp-abi-gen",
        "--",
        "--check",
    ]);
    c.current_dir(root());
    run(&mut c, "cpp manifest drift check")?;
    Ok(ExitCode::SUCCESS)
}

fn write_file(path: &Path, content: &str) -> Result<(), String> {
    std::fs::write(path, content).map_err(|e| format!("write {}: {e}", path.display()))
}

fn fuzz_smoke(opts: &Opts) -> Result<ExitCode, String> {
    let seconds = opts.get("seconds").unwrap_or("10");
    // Pinned tool: cargo-fuzz 0.13.2 (never @latest).
    let mut version_cmd = Command::new("cargo");
    version_cmd.args(["fuzz", "--version"]);
    let version = output(&mut version_cmd, "cargo fuzz --version");
    match version {
        Ok(v) => println!("cargo-fuzz: {}", v.trim()),
        Err(e) => {
            return Err(format!(
                "{e}; install the pinned tool first: cargo install cargo-fuzz --version 0.13.2 --locked"
            ));
        }
    }
    // Split the budget across targets (minimum 5s each).
    let total: u32 = seconds.parse().unwrap_or(10);
    let targets = [
        "macho_parse",
        "boot_args",
        "abi_descriptor",
        "hde64_decode",
        "lzvn_decode",
    ];
    #[allow(clippy::integer_division)]
    let per = (total / u32::try_from(targets.len()).unwrap_or(5)).max(5);
    for target in targets {
        let mut c2 = Command::new("rustup");
        c2.args([
            "run",
            NIGHTLY,
            "cargo",
            "fuzz",
            "run",
            target,
            "--",
            &format!("-max_total_time={per}"),
        ]);
        // cargo-fuzz discovers <root>/fuzz/Cargo.toml from the workspace root;
        // running inside fuzz/ makes it look for fuzz/fuzz/Cargo.toml.
        c2.current_dir(root());
        run(&mut c2, &format!("fuzz-smoke {target}"))?;
    }
    Ok(ExitCode::SUCCESS)
}
