//! The "build custom wallet" hook: build the check program of a Custom wallet from the exact
//! policy source, and hash wallet code. An owner's client that builds the same source gets the
//! same bytes, and so the same hash, as the server that uploads the code.
//!
//! The build tree is the check program of this release (`programs/check`) with the rail's
//! on-chain policy binding (`crates/policy`), embedded in the crate at the paths that they have
//! in the repository. The on-chain part of the policy source, which Core derives, takes the
//! place of `programs/check/policy/policy.rs`, and the state keys that Core gives the chain go
//! to `state.rs` beside it. The owner's values are no input: the program reads them from
//! the wallet's check state, which the owner writes.
//!
//! The build runs `cargo build-sbf` in the pinned image of `scripts/build-sbf.sh`, with the
//! tree at the same path. The image fixes the operating system, the tools and the paths, so
//! every host gives the same bytes for the same source. The tree goes into the container and the
//! program comes out of it by `docker cp`, which the Docker client streams: no folder of the
//! caller is mounted, so a client in a container that drives the Docker of its host builds as
//! well.
//!
//! A policy whose on-chain part a rules plan expresses builds nothing: its wallet runs in the
//! shared rules program of the network ([`plan_code`]).
use allowit_core::vendor::custom_build::{CustomWalletBuild, WalletCode, code, refusal};
use allowit_core::vendor::error::{Error, Result};
use sha2::{Digest as _, Sha256};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

pub struct CustomBuild;
pub static CUSTOM_BUILD: CustomBuild = CustomBuild;

/// The image that builds a check program: the one of `scripts/build-sbf.sh`, by its digest.
pub const BUILD_IMAGE: &str = "solanafoundation/solana-verifiable-build:4.3.0@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd";
/// The platform tools of `cargo build-sbf`, as in `scripts/build-sbf.sh`.
pub const PLATFORM_TOOLS: &str = "v1.57";
/// The environment variable that names the Docker binary. The default is `docker` on `PATH`.
pub const DOCKER_BIN: &str = "ALLOWIT_DOCKER_BIN";
/// The environment variable that names a folder or a volume of the Docker host which keeps the
/// downloaded platform tools between builds, as `docker create -v` takes it: a path as the
/// Docker host names it, or a volume's name. It only saves the download: the tools sit at the
/// same path in the image.
pub const TOOLS_CACHE: &str = "SBF_TOOLS_CACHE";
/// The file of the build tree that holds the on-chain part of the owner's policy source.
const POLICY_FILE: &str = "programs/check/policy/policy.rs";
/// The file of the build tree that names the state keys that the program keeps on chain.
const STATE_FILE: &str = "programs/check/policy/state.rs";
/// The program that the build writes, under the tree's target folder.
const BUILT: &str = "target/check/allowit_check.so";
/// The largest policy source that the build compiles.
const MAX_SOURCE_BYTES: usize = 262_144;
/// The longest that one build runs in the image, in seconds: a first build downloads the tools
/// and compiles every dependency in some minutes.
const BUILD_SECONDS: u32 = 3_600;
/// The text that the compiled part of a policy must not hold: a policy source is one safe file,
/// which neither runs unsafe code nor reads another file. Core's portable gate is what refuses
/// such code, however it is spelled. This list is a second check of the plain text, so it also
/// refuses the text in a comment or a name.
const FORBIDDEN_TEXT: [&str; 5] = [
    "unsafe",
    "include!",
    "include_str!",
    "include_bytes!",
    "#[path",
];

macro_rules! tree {
    ($($path:literal),* $(,)?) => {
        &[$(($path, include_bytes!(concat!("../../../", $path)).as_slice())),*]
    };
}
/// Every file that the check program compiles from, at the revision of this crate.
static TREE: &[(&str, &[u8])] = tree![
    "Cargo.toml",
    "rust-toolchain.toml",
    "crates/policy/Cargo.toml",
    "crates/policy/build.rs",
    "crates/policy/src/lib.rs",
    "programs/check/Cargo.toml",
    "programs/check/Cargo.lock",
    "programs/check/src/lib.rs",
];
/// The other members of the repository's workspace. Cargo reads their manifests to load the
/// workspace that `crates/policy` belongs to; the build compiles none of them, so each gets an
/// empty library.
static OTHER_MEMBERS: &[(&str, &[u8])] = tree![
    "crates/allowit-solana/Cargo.toml",
    "programs/vault/Cargo.toml",
];

/// The smallest bytes that the rail hashes as wallet code: the wallet code of the shared test
/// fixtures. It holds no code and deploys no usable program.
pub fn fixture_wallet_code() -> Vec<u8> {
    let mut bytes = b"\x7fELF".to_vec();
    bytes.extend_from_slice(&[0; 60]);
    bytes
}

fn toolchain_missing(message: impl Into<String>) -> Error {
    refusal(code::TOOLCHAIN_MISSING, message)
}
fn build_failed(message: impl Into<String>) -> Error {
    refusal(code::BUILD_FAILED, message)
}
/// A policy source that the source gate refuses: it needs a revised policy, not another build.
fn source_rejected(message: impl Into<String>) -> Error {
    refusal(code::SOURCE_REJECTED, message)
}

/// The on-chain part of `source` that the check program compiles, or the refusal of a source
/// that a Custom wallet of this rail cannot hold: one over the build's size limit, one whose
/// on-chain part does not pass Core's portable gate or holds a forbidden text, and one that
/// keeps more state keys on chain than a check program keeps
/// ([`crate::vault::MAX_KEPT_KEYS`]). The build and [`CustomWalletBuild::check`] make these
/// checks alike; only the build compiles the part.
pub fn onchain_part(source: &str) -> Result<String> {
    if source.len() > MAX_SOURCE_BYTES {
        return Err(Error::usage(
            "The policy source exceeds the custom wallet build limit",
        ));
    }
    let gate = |reason: String| {
        source_rejected(format!(
            "The policy source does not pass the policy source gate: {reason}. Draft the policy again."
        ))
    };
    // Core derives the part, so every client builds the same code from the same source. Only a
    // part that passes the portable gate is compiled: it cannot include a local file or run
    // code at compile time.
    let derived =
        allowit_core::policy_source::derive(source).map_err(|error| gate(error.to_string()))?;
    allowit_core::policy_source::source_shape(&derived.source)
        .map_err(|error| gate(error.to_string()))?;
    if let Some(text) = FORBIDDEN_TEXT
        .iter()
        .find(|text| derived.source.contains(*text))
    {
        return Err(gate(format!(
            "a policy source is one safe file: it must not use `{text}`"
        )));
    }
    // The wallet's check state has room for a bounded number of state keys.
    crate::vault::kept_keys(source).map_err(|error| {
        source_rejected(format!("{}. Draft the policy with fewer.", error.message))
    })?;
    Ok(derived.source)
}

/// The SHA-256 of a check program's bytes: the hash that an installation names and that the
/// rail compares with the program on the ledger. Bytes that the rail does not deploy are
/// refused: no ELF file, or more code than [`crate::loader::MAX_CODE_LEN`].
/// The first bytes of the wallet code of a custom-policy wallet that runs in the shared rules
/// program: these bytes, then the stored form of its source's rules plan
/// ([`crate::custom_plan`]). Nothing is built or uploaded for it; the network records the shared
/// program's code for it ([`crate::vault::rules_program_sha256`]).
pub const PLAN_CODE: &[u8] = b"allowit-rules-plan-v1\0";

/// The wallet code of `source` when its policy has a rules plan: [`PLAN_CODE`] and the plan.
pub fn plan_code(source: &str) -> Result<Option<Vec<u8>>> {
    let Ok(steps) = crate::custom_plan::plan(source)? else {
        return Ok(None);
    };
    let mut code = PLAN_CODE.to_vec();
    code.extend(crate::custom_plan::encode(&steps)?);
    Ok(Some(code))
}

/// The identity of wallet code on `network`, as an installation names it: the shared rules
/// program's code for the code of a rules plan, and the SHA-256 of a check program otherwise.
pub fn wallet_code_hash(network: &str, code: &[u8]) -> Result<[u8; 32]> {
    match code.strip_prefix(PLAN_CODE) {
        Some(plan) if !plan.is_empty() && plan.len() <= crate::custom_plan::MAX_PLAN_BYTES => {
            crate::vault::rules_program_sha256(network)
        }
        Some(_) => Err(Error::usage("The wallet code holds no rules plan")),
        None => check_program_hash(code),
    }
}

pub fn check_program_hash(code: &[u8]) -> Result<[u8; 32]> {
    if !code.starts_with(b"\x7fELF") {
        return Err(Error::usage("The wallet code is no program file"));
    }
    if code.len() as u64 > crate::loader::MAX_CODE_LEN {
        return Err(Error::usage(format!(
            "The wallet code has {} bytes; the rail deploys at most {}",
            code.len(),
            crate::loader::MAX_CODE_LEN
        )));
    }
    Ok(Sha256::digest(code).into())
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let failed = || Error::config("Cannot write the custom wallet build tree");
    std::fs::create_dir_all(path.parent().ok_or_else(failed)?).map_err(|_| failed())?;
    std::fs::write(path, bytes).map_err(|_| failed())
}

/// The state keys that the check program of `source` keeps on chain, as the build tree's state
/// file names them: one constant, the keys in key order, each with whether its value lives one
/// daily window. Core's derivation gives the keys, so every client writes the same file for
/// the same source. A key is letters, digits and underscores, so it is its own literal.
pub fn state_file(source: &str) -> Result<String> {
    let keys: Vec<String> = crate::vault::kept_keys(source)?
        .into_iter()
        .map(|(key, daily)| format!("(\"{key}\", {daily})"))
        .collect();
    Ok(format!(
        "pub const STATE_KEYS: &[(&str, bool)] = &[{}];\n",
        keys.join(", ")
    ))
}

/// Write the build tree under `tree`, which must not exist, with the on-chain part `policy` and
/// its state file `state`.
fn write_tree(tree: &Path, policy: &str, state: &str) -> Result<()> {
    for (path, bytes) in TREE {
        write(&tree.join(path), bytes)?;
    }
    for (manifest, bytes) in OTHER_MEMBERS {
        let manifest = tree.join(manifest);
        write(&manifest, bytes)?;
        write(&manifest.with_file_name("src").join("lib.rs"), b"")?;
    }
    write(&tree.join(POLICY_FILE), policy.as_bytes())?;
    write(&tree.join(STATE_FILE), state.as_bytes())
}

/// The last lines of a failed tool run, for the owner. Tool output is local build output.
fn tail(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    lines[lines.len().saturating_sub(12)..].join("\n")
}

/// A local folder as the Docker client takes it in `docker cp`: Windows gives a canonical path its
/// verbatim prefix, which Docker does not read.
fn mount(path: &Path) -> String {
    let text = path.display().to_string();
    text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned()
}

/// Whether the output of a failed Docker command says that Docker itself did not run the build:
/// its engine is not running, or it could not get the image.
fn docker_unavailable(stderr: &str) -> bool {
    [
        "Cannot connect to the Docker daemon",
        "failed to connect to the docker API",
        "docker daemon is not running",
        "Unable to find image",
        "pull access denied",
        "manifest unknown",
    ]
    .iter()
    .any(|text| stderr.contains(text))
}

/// The exit code of a build that was killed: the time limit of the build kills it so, and so
/// does a system that has no memory left for the container.
const KILLED: i32 = 137;

/// The refusal of a Docker command that ended with the exit code `code` and wrote `stderr`.
fn build_refusal(code: Option<i32>, stderr: &[u8]) -> Error {
    let log = tail(stderr);
    if docker_unavailable(&String::from_utf8_lossy(stderr)) {
        return toolchain_missing(format!(
            "Docker did not run the build. Start Docker, check the network access to its registry, then build again.\n{log}"
        ));
    }
    if code == Some(KILLED) {
        return build_failed(format!(
            "The build of the wallet code was stopped: it ran over {} minutes, or the machine had no memory left for it. Build again.\n{log}",
            BUILD_SECONDS / 60
        ));
    }
    build_failed(format!(
        "The wallet code did not build. Check the network access to crates.io and GitHub, then build again.\n{log}"
    ))
}

/// Copy `tree` into the created `container`, run its build, and copy the program that it wrote
/// to `built`.
fn run_in(docker: &Path, container: &str, tree: &Path, built: &Path) -> Result<Vec<u8>> {
    let step = |args: &[&str]| -> Result<()> {
        let output = Command::new(docker)
            .args(args)
            .output()
            .map_err(|_| toolchain_missing("Docker did not start. Install it again."))?;
        if !output.status.success() {
            return Err(build_refusal(output.status.code(), &output.stderr));
        }
        Ok(())
    };
    let into = format!("{container}:/build");
    step(&["cp", &format!("{}/.", mount(tree)), &into])?;
    step(&["start", "-a", container])?;
    if built.exists() {
        std::fs::remove_file(built)
            .map_err(|_| Error::config("Cannot prepare the custom wallet build folder"))?;
    }
    step(&["cp", &format!("{container}:/build/{BUILT}"), &mount(built)])
        .map_err(|_| build_failed("The build wrote no wallet code. Build again."))?;
    std::fs::read(built).map_err(|_| build_failed("The build wrote no wallet code. Build again."))
}

/// Build the check program of `source` with the Docker binary `docker`.
pub(crate) fn build_with(docker: &Path, source: &str, work: &Path) -> Result<WalletCode> {
    let policy = onchain_part(source)?;
    let unusable = || Error::config("Cannot prepare the custom wallet build folder");
    std::fs::create_dir_all(work).map_err(|_| unusable())?;
    let work = work.canonicalize().map_err(|_| unusable())?;
    let tree = work.join("tree");
    if tree.exists() {
        std::fs::remove_dir_all(&tree).map_err(|_| unusable())?;
    }
    write_tree(&tree, &policy, &state_file(source)?)?;
    let version = Command::new(docker)
        .arg("--version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|text| text.lines().next().map(|line| line.trim().to_owned()))
        .ok_or_else(|| {
            toolchain_missing(format!(
                "Docker is missing. The wallet code builds in a pinned image, so that every device gives the same code. Install Docker (https://docs.docker.com/get-docker/), or name its binary in {DOCKER_BIN}. Then run the build again."
            ))
        })?;
    allowit_core::client::progress::report(
        "Building the wallet code in the pinned image; a first build downloads the tools and takes some minutes",
    );
    // The container is created with the build's command, the tree is copied into it, the build
    // runs, and the program is copied out of it. The container is removed in every case.
    let mut create = Command::new(docker);
    create.args(["create", "--platform", "linux/amd64"]);
    if let Some(cache) = std::env::var_os(TOOLS_CACHE).filter(|value| !value.is_empty()) {
        create
            .arg("-v")
            .arg(format!("{}:/root/.cache/solana", cache.to_string_lossy()));
    }
    let created = create
        .args(["-w", "/build", "-e", "CARGO_TARGET_DIR=/build/target"])
        .arg(BUILD_IMAGE)
        // The command is fixed text: nothing of the source or of a path is in it.
        .args(["bash", "-euc"])
        .arg(format!(
            "timeout --signal=KILL {BUILD_SECONDS} cargo build-sbf --manifest-path programs/check/Cargo.toml --arch v3 --optimize-size --tools-version {PLATFORM_TOOLS} --sbf-out-dir target/check -- --locked"
        ))
        .output()
        .map_err(|_| toolchain_missing("Docker did not start. Install it again."))?;
    if !created.status.success() {
        return Err(build_refusal(created.status.code(), &created.stderr));
    }
    let container = String::from_utf8(created.stdout)
        .ok()
        .map(|text| text.trim().to_owned())
        .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()))
        .ok_or_else(|| build_failed("Docker did not name the build's container. Build again."))?;
    let built = work.join("allowit_check.so");
    let program = run_in(docker, &container, &tree, &built);
    // The container goes in every case; a removal that fails leaves only a stopped container.
    let _ = Command::new(docker).args(["rm", "-f", &container]).output();
    let program = program?;
    let code_hash = check_program_hash(&program)
        .map_err(|reason| build_failed(format!("The built wallet code is invalid: {reason}")))?;
    Ok(WalletCode {
        code: program,
        code_hash,
        toolchain: format!("{version}; {BUILD_IMAGE}; platform tools {PLATFORM_TOOLS}"),
    })
}

impl CustomWalletBuild for CustomBuild {
    /// The build of a policy whose on-chain part a rules plan expresses is the plan itself: its
    /// wallet runs in the shared rules program of the network, and nothing is compiled.
    fn build(&self, network: &str, source: &str, work: &Path) -> Result<WalletCode> {
        crate::networks::network(network)?;
        if let Some(code) = plan_code(source)? {
            return Ok(WalletCode {
                code_hash: crate::vault::rules_program_sha256(network)?,
                code,
                toolchain: "the shared rules program of the network; nothing is built".into(),
            });
        }
        let docker = std::env::var_os(DOCKER_BIN)
            .filter(|value| !value.is_empty())
            .map_or_else(|| PathBuf::from("docker"), PathBuf::from);
        build_with(&docker, source, work)
    }
    /// The SHA-256 of a check program, as an installation names it and the rail reads it from
    /// the ledger.
    fn code_hash(&self, network: &str, code: &[u8]) -> Result<[u8; 32]> {
        crate::networks::network(network)?;
        wallet_code_hash(network, code)
    }
    /// The build's own checks of `source`, without the build ([`onchain_part`]).
    fn check(&self, network: &str, source: &str) -> Result<()> {
        crate::networks::network(network)?;
        onchain_part(source).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allowit_core::vendor::custom_build::check_code_hash;

    const NETWORK: &str = crate::DEVNET;
    const SOURCE: &str = include_str!("../../../programs/check/policy/policy.rs");

    fn refused(error: Error) -> String {
        error.api_code.unwrap_or_default()
    }

    /// A source with a rules plan builds nothing: its code is the plan, whose identity on the
    /// network is the shared rules program's code. A source without one is compiled.
    #[test]
    fn a_source_with_a_rules_plan_is_built_as_its_plan() {
        const PAPER: &str = include_str!("../tests/fixtures/sample-mandate.rs");
        let work = std::env::temp_dir();
        let built = CUSTOM_BUILD.build(NETWORK, PAPER, &work).unwrap();
        assert!(built.code.starts_with(PLAN_CODE));
        assert_eq!(built.code_hash, crate::vault::RULES_DEVNET_SHA256);
        assert_eq!(
            CUSTOM_BUILD.code_hash(NETWORK, &built.code).unwrap(),
            built.code_hash
        );
        check_code_hash(&built.code_hash, &built.code_hash).unwrap();
        // The sample of `programs/check` keeps state of its own: it has no plan.
        assert_eq!(plan_code(SOURCE).unwrap(), None);
        assert!(CUSTOM_BUILD.code_hash(NETWORK, PLAN_CODE).is_err());
        assert!(CUSTOM_BUILD.code_hash(NETWORK, b"not a program").is_err());
    }

    /// The Custom draft of the second live run on Devnet asks its owner above a threshold. Its
    /// on-chain part keeps the canonical checks and the threshold's read, which a rules plan
    /// expresses: the build is the plan, for the shared rules program, and runs no Docker.
    #[test]
    fn a_policy_that_asks_its_owner_is_built_as_its_plan_without_docker() {
        const OWNER_DECISION: &str = include_str!("../tests/fixtures/owner-decision.rs");
        let work = std::env::temp_dir().join("allowit-solana-custom-build-owner-decision");
        let _ = std::fs::remove_dir_all(&work);
        let built = CUSTOM_BUILD.build(NETWORK, OWNER_DECISION, &work).unwrap();
        assert!(built.code.starts_with(PLAN_CODE));
        assert_eq!(
            built.code[PLAN_CODE.len()..],
            crate::custom_plan::encode(&crate::custom_plan::plan(OWNER_DECISION).unwrap().unwrap())
                .unwrap()
        );
        assert_eq!(built.code_hash, crate::vault::RULES_DEVNET_SHA256);
        // Nothing was written for a build.
        assert!(!work.join("tree").exists());
    }

    /// A fake Docker binary that records each call's arguments, one line each, in `log`. It
    /// names its container `fakecontainer` and succeeds; it copies no program out.
    fn fake_docker(dir: &Path) -> (PathBuf, PathBuf) {
        std::fs::create_dir_all(dir).unwrap();
        let log = dir.join("calls.log");
        let _ = std::fs::remove_file(&log);
        #[cfg(windows)]
        let (docker, script) = (
            dir.join("docker.cmd"),
            format!(
                "@echo off\r\necho %*>>\"{}\"\r\nif \"%1\"==\"--version\" echo Docker version fake\r\nif \"%1\"==\"create\" echo fakecontainer\r\nexit /b 0\r\n",
                log.display()
            ),
        );
        #[cfg(not(windows))]
        let (docker, script) = (
            dir.join("docker"),
            format!(
                "#!/bin/sh\necho \"$*\" >> '{}'\n[ \"$1\" = --version ] && echo 'Docker version fake'\n[ \"$1\" = create ] && echo fakecontainer\nexit 0\n",
                log.display()
            ),
        );
        std::fs::write(&docker, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&docker, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        (docker, log)
    }

    /// The build mounts no folder of the caller: the tree goes into the container by `docker
    /// cp`, the program comes out the same way, and the container is removed even when the
    /// build wrote nothing.
    #[test]
    fn the_build_copies_its_tree_into_the_container_and_mounts_none() {
        let dir = std::env::temp_dir().join("allowit-solana-custom-build-fake-docker");
        let _ = std::fs::remove_dir_all(&dir);
        let (docker, log) = fake_docker(&dir.join("bin"));
        let work = dir.join("work");
        let error = build_with(&docker, SOURCE, &work).unwrap_err();
        // The fake copies no program out.
        assert_eq!(refused(error), code::BUILD_FAILED);
        let calls = std::fs::read_to_string(&log).unwrap();
        let calls: Vec<&str> = calls.lines().map(str::trim).collect();
        let tree = mount(&work.canonicalize().unwrap().join("tree"));
        // No call mounts the tree, and no call runs a container with a mount.
        assert!(
            calls
                .iter()
                .all(|call| !call.contains(&format!("{tree}:")) && !call.starts_with("run")),
            "{calls:?}"
        );
        let verbs: Vec<&str> = calls
            .iter()
            .map(|call| call.split_whitespace().next().unwrap_or_default())
            .collect();
        assert_eq!(verbs, ["--version", "create", "cp", "start", "cp", "rm"]);
        assert!(calls[1].contains(BUILD_IMAGE), "{}", calls[1]);
        assert!(
            calls[2].contains(&tree) && calls[2].contains("fakecontainer:/build"),
            "{}",
            calls[2]
        );
        assert_eq!(calls[3].replace('"', ""), "start -a fakecontainer");
        assert!(
            calls[4].contains("fakecontainer:/build/target/check/allowit_check.so"),
            "{}",
            calls[4]
        );
        assert_eq!(calls[5].replace('"', ""), "rm -f fakecontainer");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_sample_policy_is_its_own_on_chain_part() {
        // The sample names no server function: Core's derivation leaves it as it is, so the
        // hook compiles the bytes that `scripts/build-sbf.sh` compiles.
        assert_eq!(onchain_part(SOURCE).unwrap(), SOURCE);
        // Its state file in the repository is the one that the hook writes: a daily count and
        // a lasting figure, which the program keeps in the wallet's check state.
        assert_eq!(
            state_file(SOURCE).unwrap(),
            include_str!("../../../programs/check/policy/state.rs")
        );
        assert_eq!(
            state_file(SOURCE).unwrap(),
            "pub const STATE_KEYS: &[(&str, bool)] = &[(\"day_count\", true), (\"largest\", false)];\n"
        );
        let stateless = "use allowit::prelude::*;\npub fn execute(_: &AllowitContext) -> allowit::Result {\n    Ok(())\n}\n";
        assert_eq!(
            state_file(stateless).unwrap(),
            "pub const STATE_KEYS: &[(&str, bool)] = &[];\n"
        );
        CUSTOM_BUILD.check(NETWORK, SOURCE).unwrap();
        assert!(CUSTOM_BUILD.check("solana:other", SOURCE).is_err());
    }

    #[test]
    fn a_source_that_the_wallet_cannot_hold_is_refused_before_a_build() {
        let work = std::env::temp_dir().join("allowit-solana-custom-build-refusals");
        // No Docker is asked: the source is refused first.
        let build = |source: &str| build_with(Path::new("/nonexistent/docker"), source, &work);
        let large = format!("{SOURCE}\n// {}", "x".repeat(MAX_SOURCE_BYTES));
        assert!(build(&large).is_err());
        assert!(CUSTOM_BUILD.check(NETWORK, &large).is_err());
        for forbidden in ["// unsafe", "// include!(\"x\")", "// #[path = \"x\"]"] {
            let source = format!("{SOURCE}\n{forbidden}\n");
            assert_eq!(
                refused(CUSTOM_BUILD.check(NETWORK, &source).unwrap_err()),
                code::SOURCE_REJECTED,
                "{forbidden}"
            );
            assert_eq!(refused(build(&source).unwrap_err()), code::SOURCE_REJECTED);
        }
        // A policy may keep state of its own on chain, up to the keys that a check program
        // keeps: one key more is refused.
        let keeping = |keys: usize| {
            let writes: String = (0..keys)
                .map(|i| {
                    format!(
                        "    allowit::set_state(ctx, \"k{i}\", ctx.request.amount)?;
"
                    )
                })
                .collect();
            format!(
                "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {{
{writes}    Ok(())
}}
"
            )
        };
        CUSTOM_BUILD
            .check(NETWORK, &keeping(crate::vault::MAX_KEPT_KEYS))
            .unwrap();
        assert_eq!(
            refused(
                CUSTOM_BUILD
                    .check(NETWORK, &keeping(crate::vault::MAX_KEPT_KEYS + 1))
                    .unwrap_err()
            ),
            code::SOURCE_REJECTED
        );
        // Text that is no policy source.
        assert_eq!(
            refused(CUSTOM_BUILD.check(NETWORK, "fn main() {}").unwrap_err()),
            code::SOURCE_REJECTED
        );
    }

    #[test]
    fn a_missing_docker_is_a_typed_toolchain_refusal() {
        let work = std::env::temp_dir().join("allowit-solana-custom-build-no-docker");
        let error = build_with(Path::new("/nonexistent/docker"), SOURCE, &work).unwrap_err();
        assert_eq!(refused(error.clone()), code::TOOLCHAIN_MISSING);
        assert!(error.message.contains(DOCKER_BIN), "{}", error.message);
        // The tree is written before Docker is asked: the policy sits where the program reads it.
        let written = std::fs::read_to_string(work.join("tree").join(POLICY_FILE)).unwrap();
        assert_eq!(written, SOURCE);
        let state = std::fs::read_to_string(work.join("tree").join(STATE_FILE)).unwrap();
        assert_eq!(state, state_file(SOURCE).unwrap());
        for (path, bytes) in TREE {
            assert_eq!(&std::fs::read(work.join("tree").join(path)).unwrap(), bytes);
        }
        let _ = std::fs::remove_dir_all(&work);
    }

    /// A build that did not end well is one of three refusals: Docker itself did not run it, the
    /// build was killed, or the tools failed.
    #[test]
    fn a_failed_build_says_what_stopped_it() {
        let docker = build_refusal(
            Some(125),
            b"docker: Cannot connect to the Docker daemon at unix:///var/run/docker.sock.",
        );
        assert_eq!(refused(docker.clone()), code::TOOLCHAIN_MISSING);
        assert!(
            docker.message.contains("Start Docker"),
            "{}",
            docker.message
        );
        // A kill names the limit, whatever the last lines of the tools say.
        let killed = build_refusal(Some(KILLED), b"   Compiling allowit-check v0.1.0\nKilled");
        assert_eq!(refused(killed.clone()), code::BUILD_FAILED);
        assert!(
            killed.message.contains("ran over 60 minutes"),
            "{}",
            killed.message
        );
        assert!(killed.message.contains("Killed"));
        // Anything else is the tools' failure, with their last lines.
        let failed = build_refusal(Some(101), b"error: could not compile `allowit-check`");
        assert_eq!(refused(failed.clone()), code::BUILD_FAILED);
        assert!(
            failed.message.contains("crates.io") && failed.message.contains("could not compile")
        );
        assert_eq!(refused(build_refusal(None, b"")), code::BUILD_FAILED);
    }

    /// The wallet code of the shared test fixtures is code that the rail hashes: the SDK's tests
    /// of the build hash it through this hook.
    #[test]
    fn the_rail_hashes_the_wallet_code_of_its_fixtures() {
        let code = fixture_wallet_code();
        assert_eq!(&code[..4], [0x7f, b'E', b'L', b'F']);
        assert_eq!(
            CUSTOM_BUILD.code_hash(NETWORK, &code).unwrap(),
            <[u8; 32]>::from(Sha256::digest(&code))
        );
    }

    #[test]
    fn code_other_than_the_clients_build_is_refused() {
        let mut program = b"\x7fELF".to_vec();
        program.extend_from_slice(&[7; 60]);
        let built = CUSTOM_BUILD.code_hash(NETWORK, &program).unwrap();
        assert_eq!(built, <[u8; 32]>::from(Sha256::digest(&program)));
        check_code_hash(&built, &built).unwrap();
        assert_eq!(
            refused(check_code_hash(&built, &[8; 32]).unwrap_err()),
            code::CODE_HASH_MISMATCH
        );
        // Bytes that the rail does not deploy have no hash.
        assert!(CUSTOM_BUILD.code_hash(NETWORK, b"\0asm\x01\0\0\0").is_err());
        let long = [
            b"\x7fELF".as_slice(),
            &vec![0; crate::loader::MAX_CODE_LEN as usize],
        ]
        .concat();
        assert!(CUSTOM_BUILD.code_hash(NETWORK, &long).is_err());
    }

    /// The whole build, in the pinned image: it needs Docker and the network, so it runs only
    /// when asked (`cargo test -- --ignored`). The hook gives the bytes of the program that
    /// `scripts/build-sbf.sh` built from the same source.
    #[test]
    #[ignore = "needs Docker and the network"]
    fn the_hook_builds_the_bytes_of_the_repository_build() {
        let work = std::env::temp_dir().join("allowit-solana-custom-build");
        let built = CUSTOM_BUILD.build(NETWORK, SOURCE, &work).unwrap();
        let deployed = std::env::var_os("SBF_OUT_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy")
            })
            .join("authored_policy.so");
        let expected = std::fs::read(deployed).unwrap();
        assert_eq!(built.code_hash, check_program_hash(&expected).unwrap());
        assert_eq!(built.code, expected);
        println!("{} bytes; {}", built.code.len(), built.toolchain);
    }
}
