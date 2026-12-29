//! `cargo xtask`: builds, installs and tests the app.

mod test_app;

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    thread::sleep,
    time::Duration,
};

const DISTRIBUTION: &str = "Developer ID Application";

type Result<T = ()> = std::result::Result<T, String>;

const USAGE: &str = "\
cargo xtask build [--bundles KINDS] [--target TRIPLE]
                                      The app and its installers, in target/release/bundle
cargo xtask install                   Builds it and puts it in /Applications (macOS)
cargo xtask test                      Every test, including the real app
cargo xtask test-app                  Only the real app, on a throwaway vault";

fn main() -> ExitCode {
    let mut arguments = env::args().skip(1);
    let task = arguments.next().unwrap_or_default();
    let rest: Vec<_> = arguments.collect();
    let result = match task.as_str() {
        // A development certificate has the name of its owner, so it isn't for sharing.
        "build" => build(&rest, &[DISTRIBUTION]),
        "install" => install(),
        "test" => cargo(&["test"]).and_then(|()| test_app::run()),
        "test-app" => test_app::run(),
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().expect("the workspace").into()
}

fn run(command: &mut Command) -> Result {
    let status = command.status().map_err(|e| format!("Couldn't run {}: {e}", command.get_program().display()))?;
    if status.success() { Ok(()) } else { Err(format!("{} failed.", command.get_program().display())) }
}

fn cargo(arguments: &[&str]) -> Result {
    run(Command::new(env!("CARGO")).args(arguments).current_dir(root()))
}

/// The app carries `akv` inside, under a name that says which computer it's for.
fn prepare(profile: &str, target: Option<&str>) -> Result {
    let mut arguments = vec!["build", "--package", "akv"];
    if profile == "release" {
        arguments.push("--release");
    }
    arguments.extend(target.into_iter().flat_map(|t| ["--target", t]));
    run(anonymous(Command::new(env!("CARGO")).args(arguments).current_dir(root())))?;
    let version = Command::new("rustc").arg("-vV").output().map_err(|e| e.to_string())?;
    let version = String::from_utf8_lossy(&version.stdout).into_owned();
    let computer = target.or_else(|| version.lines().find_map(|l| l.strip_prefix("host: "))).ok_or("rustc didn't say which computer this is.")?;
    let folder = root().join("app/binaries");
    let extension = env::consts::EXE_SUFFIX;
    fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
    let built = root().join("target").join(target.unwrap_or_default()).join(profile).join(format!("akv{extension}"));
    fs::copy(built, folder.join(format!("akv-{computer}{extension}"))).map_err(|e| e.to_string())?;
    Ok(())
}

/// Leaves the folders of this computer, and so the name of whoever builds it, out of the program.
fn anonymous(command: &mut Command) -> &mut Command {
    let home = env::home_dir().unwrap_or_default();
    let libraries = env::var_os("CARGO_HOME").map_or(home.join(".cargo"), PathBuf::from);
    // The last one that matches wins.
    let names = [(home, "home"), (libraries, "cargo"), (root(), "agent-key-vault")];
    let flags: Vec<_> = names.iter().map(|(folder, name)| format!("--remap-path-prefix={}={name}", folder.display())).collect();
    command.env("CARGO_ENCODED_RUSTFLAGS", flags.join("\x1f"))
}

fn build(arguments: &[String], certificates: &[&str]) -> Result {
    let target = arguments.iter().position(|a| a == "--target").and_then(|i| arguments.get(i + 1));
    prepare("release", target.map(String::as_str))?;
    let mut command = Command::new(if cfg!(windows) { "npx.cmd" } else { "npx" });
    command.args(["--yes", "@tauri-apps/cli@2", "build"]).args(arguments).current_dir(root().join("app"));
    if cfg!(target_os = "macos") && env::var_os("APPLE_SIGNING_IDENTITY").is_none() {
        let identity = signing_identity(certificates);
        println!("Signing with {}", if identity == "-" { "no certificate" } else { &identity });
        command.env("APPLE_SIGNING_IDENTITY", identity);
    }
    run(anonymous(&mut command))
}

fn signing_identity(certificates: &[&str]) -> String {
    let output = Command::new("security").args(["find-identity", "-v", "-p", "codesigning"]).output();
    let text = output.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    let names: Vec<_> = text.lines().filter_map(|l| l.split('"').nth(1)).collect();
    let found = certificates.iter().find_map(|kind| names.iter().find(|n| n.starts_with(*kind)));
    found.map_or("-".into(), |n| n.to_string())
}

fn install() -> Result {
    if !cfg!(target_os = "macos") {
        return Err("Run `cargo xtask build` and open the installer in target/release/bundle.".into());
    }
    // Any certificate lets macOS know it's the same app after an update, so it doesn't ask again for the key it remembers.
    build(&["--bundles".into(), "app".into()], &[DISTRIBUTION, "Apple Development"])?;
    let app = "/Applications/Agent Key Vault.app";
    let _ = Command::new("osascript").args(["-e", "quit app id \"com.dphidalgo.agent-key-vault\""]).output();
    // macOS doesn't open an app that is still closing.
    let program = format!("{app}/Contents/MacOS/agent-key-vault");
    let is_open = || Command::new("pgrep").args(["-f", &program]).output().is_ok_and(|o| o.status.success());
    for _ in 0..50 {
        if !is_open() {
            break;
        }
        sleep(Duration::from_millis(200));
    }
    if Path::new(app).exists() {
        fs::remove_dir_all(app).map_err(|e| e.to_string())?;
    }
    run(Command::new("ditto").arg(root().join("target/release/bundle/macos/Agent Key Vault.app")).arg(app))?;
    run(Command::new("open").arg(app))
}
