//! `cargo xtask`: builds, installs and tests the app.

mod test_app;

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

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
        "build" => build(&rest),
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
    cargo(&arguments)?;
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

fn build(arguments: &[String]) -> Result {
    let target = arguments.iter().position(|a| a == "--target").and_then(|i| arguments.get(i + 1));
    prepare("release", target.map(String::as_str))?;
    let mut command = Command::new(if cfg!(windows) { "npx.cmd" } else { "npx" });
    command.args(["--yes", "@tauri-apps/cli@2", "build"]).args(arguments).current_dir(root().join("app"));
    if cfg!(target_os = "macos") && env::var_os("APPLE_SIGNING_IDENTITY").is_none() {
        let identity = signing_identity();
        println!("Signing with {}", if identity == "-" { "no certificate" } else { &identity });
        command.env("APPLE_SIGNING_IDENTITY", identity);
    }
    run(&mut command)
}

/// A real certificate keeps the keychain and notification permissions between builds.
fn signing_identity() -> String {
    let output = Command::new("security").args(["find-identity", "-v", "-p", "codesigning"]).output();
    let text = output.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    let names: Vec<_> = text.lines().filter_map(|l| l.split('"').nth(1)).collect();
    let found = ["Developer ID Application", "Apple Development"].iter().find_map(|kind| names.iter().find(|n| n.starts_with(kind)));
    found.map_or("-".into(), |n| n.to_string())
}

fn install() -> Result {
    if !cfg!(target_os = "macos") {
        return Err("Run `cargo xtask build` and open the installer in target/release/bundle.".into());
    }
    build(&["--bundles".into(), "app".into()])?;
    let _ = Command::new("osascript").args(["-e", "quit app id \"com.dphidalgo.agent-key-vault\""]).output();
    let app = "/Applications/Agent Key Vault.app";
    if Path::new(app).exists() {
        fs::remove_dir_all(app).map_err(|e| e.to_string())?;
    }
    run(Command::new("ditto").arg(root().join("target/release/bundle/macos/Agent Key Vault.app")).arg(app))?;
    run(Command::new("open").arg(app))
}
