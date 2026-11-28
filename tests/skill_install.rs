//! `mpx skill install` as a process: where the skill lands under a home
//! directory, and the JSON line the Multiplex app reads.

use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};

fn mpx(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mpx"));
    command.env("HOME", home).env_remove("CLAUDE_CONFIG_DIR");
    command
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn skill_under(base: &Path, skills_dir: &str) -> String {
    std::fs::read_to_string(base.join(skills_dir).join("multiplex/SKILL.md")).unwrap()
}

fn report(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("{e}: {} / {}", text(&output.stdout), text(&output.stderr)))
}

#[test]
fn install_fills_the_shared_and_the_claude_skills_directories() {
    let home = tempfile::tempdir().unwrap();
    let output = mpx(home.path())
        .args(["skill", "install"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", text(&output.stderr));

    let printed = mpx(home.path()).args(["skill", "print"]).output().unwrap();
    let skill = text(&printed.stdout);
    assert!(skill.starts_with("---\nname: multiplex\n"));
    assert_eq!(skill_under(home.path(), ".agents/skills"), skill);
    assert_eq!(skill_under(home.path(), ".claude/skills"), skill);

    let said = text(&output.stdout);
    assert!(said.contains(".agents/skills/multiplex/SKILL.md"), "{said}");
    assert!(said.contains(".claude/skills/multiplex/SKILL.md"), "{said}");
}

#[test]
fn a_relocated_claude_config_gets_the_claude_copy() {
    let home = tempfile::tempdir().unwrap();
    let config = tempfile::tempdir().unwrap();
    let output = mpx(home.path())
        .args(["skill", "install", "--json"])
        .env("CLAUDE_CONFIG_DIR", config.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(!home.path().join(".claude").exists());
    assert!(!skill_under(config.path(), "skills").is_empty());
    assert!(!skill_under(home.path(), ".agents/skills").is_empty());
}

#[test]
fn json_names_every_file_installed_on_one_line() {
    let home = tempfile::tempdir().unwrap();
    let output = mpx(home.path())
        .args(["skill", "install", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout).lines().count(), 1);
    let report = report(&output);
    assert_eq!(report["skill"], "multiplex");
    let installed: Vec<&str> = report["installed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|path| path.as_str().unwrap())
        .collect();
    assert_eq!(
        installed,
        [
            home.path()
                .join(".agents/skills/multiplex/SKILL.md")
                .to_str()
                .unwrap(),
            home.path()
                .join(".claude/skills/multiplex/SKILL.md")
                .to_str()
                .unwrap(),
        ]
    );
    assert_eq!(report["failed"], serde_json::json!([]));
}

#[test]
fn named_directories_replace_the_defaults() {
    let home = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let output = mpx(home.path())
        .current_dir(project.path())
        .args([
            "skill",
            "install",
            "--dir",
            ".agents/skills",
            "--dir",
            ".claude/skills",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(!skill_under(project.path(), ".agents/skills").is_empty());
    assert!(!skill_under(project.path(), ".claude/skills").is_empty());
    assert!(
        std::fs::read_dir(home.path()).unwrap().next().is_none(),
        "nothing lands in the home directory"
    );
}

/// `--dir .claude` means the skills directory inside it: the skill at
/// `.claude/multiplex/SKILL.md` would be one no agent reads.
#[test]
fn an_agents_own_directory_takes_the_skill_in_its_skills_directory() {
    let home = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    let output = mpx(home.path())
        .current_dir(project.path())
        .args(["skill", "install", "--dir", ".agents", "--dir", ".claude"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(!skill_under(project.path(), ".agents/skills").is_empty());
    assert!(!skill_under(project.path(), ".claude/skills").is_empty());
    assert!(!project.path().join(".claude/multiplex").exists());
    assert!(!project.path().join(".agents/multiplex").exists());
}

/// One directory that cannot take the skill fails the command, names the
/// directory, and leaves the others installed.
#[test]
fn a_directory_that_cannot_be_written_fails_the_command_but_not_the_rest() {
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(home.path().join(".claude")).unwrap();
    std::fs::write(
        home.path().join(".claude/skills"),
        "a file, not a directory",
    )
    .unwrap();
    let output = mpx(home.path())
        .args(["skill", "install", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report = report(&output);
    assert_eq!(report["installed"].as_array().unwrap().len(), 1);
    let failed = report["failed"].as_array().unwrap();
    assert_eq!(failed.len(), 1);
    assert_eq!(
        failed[0]["dir"],
        home.path().join(".claude/skills").to_str().unwrap()
    );
    assert!(!failed[0]["error"].as_str().unwrap().is_empty());
    assert!(text(&output.stderr).contains("cannot write into"));
    assert!(!skill_under(home.path(), ".agents/skills").is_empty());
}

#[test]
fn without_a_home_directory_it_asks_for_one() {
    let output = Command::new(env!("CARGO_BIN_EXE_mpx"))
        .args(["skill", "install"])
        .env_remove("HOME")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("--dir"));
}

/// The app tells an older `mpx` from a failed install by this exit.
#[test]
fn the_retired_agent_flag_is_a_usage_error() {
    let home = tempfile::tempdir().unwrap();
    let output = mpx(home.path())
        .args(["skill", "install", "--agent", "codex"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(std::fs::read_dir(home.path()).unwrap().next().is_none());
}
