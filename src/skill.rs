//! `mpx skill` — ships the `multiplex` agent skill with the binary, so the
//! instructions an agent reads always match the `mpx browser` it calls.
//!
//! One source: `skills/multiplex/SKILL.md`, embedded here and written out as
//! a plain skill directory. There is no plugin or marketplace beside it —
//! a second channel would be a second copy that updates on its own schedule.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub const SKILL_NAME: &str = "multiplex";
pub const SKILL_MD: &str = include_str!("../skills/multiplex/SKILL.md");

/// The skills directories an install fills when none is named, both under
/// the home directory:
///
/// - `.agents/skills` — the location agents share (Codex reads its user
///   skills from here, and so do others).
/// - `.claude/skills` — Claude Code, which reads only its own. It honours
///   `CLAUDE_CONFIG_DIR`, and a relocated config root keeps its skills
///   there too.
pub fn default_skills_dirs() -> std::io::Result<Vec<PathBuf>> {
    Ok(skills_dirs_under(
        &crate::runtime::home()?,
        std::env::var_os("CLAUDE_CONFIG_DIR"),
    ))
}

fn skills_dirs_under(home: &Path, claude_config_dir: Option<OsString>) -> Vec<PathBuf> {
    let claude = claude_config_dir
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".claude"));
    vec![home.join(".agents").join("skills"), claude.join("skills")]
}

/// What `--dir` names: a skills directory — or an agent's own directory
/// (`.agents`, `.claude`), which stands for the `skills` inside it. Nobody
/// keeps skills in a directory called `.claude` itself, and
/// `~/.claude/multiplex/SKILL.md` would be an install no agent ever reads.
pub fn skills_dir_named(dir: PathBuf) -> PathBuf {
    match dir.file_name().and_then(|name| name.to_str()) {
        Some(".agents" | ".claude") => dir.join("skills"),
        _ => dir,
    }
}

/// Writes `<skills_dir>/multiplex/SKILL.md`, replacing an older copy.
/// Returns the file written. The new copy is written beside the old one and
/// renamed over it, so a symlink planted at either name is replaced, never
/// written through; a symlinked skill directory is refused.
pub fn install(skills_dir: &Path) -> std::io::Result<PathBuf> {
    let dir = skills_dir.join(SKILL_NAME);
    if is_symlink(&dir) {
        return Err(std::io::Error::other(format!(
            "{} is a symlink — remove it first",
            dir.display()
        )));
    }
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("SKILL.md");
    crate::authkeys::write_atomically(&path, SKILL_MD)?;
    Ok(path)
}

/// Installs into each of `skills_dirs`: one answer per directory, in order —
/// the `SKILL.md` an agent now finds there, or why there is none.
///
/// A skill directory that is a symlink to one written in the same call is
/// already served and counts as installed: skill managers link
/// `~/.claude/skills/<name>` to `~/.agents/skills/<name>`, and refusing that
/// would fail every default install on such a machine. A symlink that leads
/// anywhere else is still refused.
pub fn install_all(skills_dirs: &[PathBuf]) -> Vec<std::io::Result<PathBuf>> {
    let mut written = Vec::new();
    let mut answers: Vec<Option<std::io::Result<PathBuf>>> = Vec::new();
    for skills_dir in skills_dirs {
        let dir = skills_dir.join(SKILL_NAME);
        if is_symlink(&dir) {
            answers.push(None);
            continue;
        }
        let answer = install(skills_dir);
        if answer.is_ok() {
            written.extend(std::fs::canonicalize(&dir));
        }
        answers.push(Some(answer));
    }
    skills_dirs
        .iter()
        .zip(answers)
        .map(|(skills_dir, answer)| {
            answer.unwrap_or_else(|| {
                let dir = skills_dir.join(SKILL_NAME);
                match std::fs::canonicalize(&dir) {
                    Ok(real) if written.contains(&real) => Ok(dir.join("SKILL.md")),
                    // Not written in this call: `install` words the refusal.
                    _ => install(skills_dir),
                }
            })
        })
        .collect()
}

fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn skill_in(skills_dir: &Path) -> PathBuf {
        skills_dir.join("multiplex").join("SKILL.md")
    }

    #[test]
    fn the_skill_carries_frontmatter_an_agent_can_index() {
        assert!(SKILL_MD.starts_with("---\nname: multiplex\ndescription: "));
        assert!(SKILL_MD.contains("mpx browser snapshot"));
    }

    #[test]
    fn an_install_with_no_directory_named_fills_the_shared_and_the_claude_one() {
        assert_eq!(
            skills_dirs_under(Path::new("/home/u"), None),
            [
                PathBuf::from("/home/u/.agents/skills"),
                PathBuf::from("/home/u/.claude/skills"),
            ]
        );
    }

    #[test]
    fn a_relocated_claude_config_keeps_its_skills() {
        assert_eq!(
            skills_dirs_under(Path::new("/home/u"), Some("/srv/claude".into())),
            [
                PathBuf::from("/home/u/.agents/skills"),
                PathBuf::from("/srv/claude/skills"),
            ]
        );
        // Set but empty is not a directory to write into.
        assert_eq!(
            skills_dirs_under(Path::new("/home/u"), Some(OsString::new()))[1],
            PathBuf::from("/home/u/.claude/skills")
        );
    }

    #[test]
    fn an_agents_own_directory_stands_for_the_skills_inside_it() {
        for (named, meant) in [
            ("/home/u/.claude", "/home/u/.claude/skills"),
            ("/home/u/.agents/", "/home/u/.agents/skills"),
            (".agents", ".agents/skills"),
            // Already a skills directory, or anything else: as given.
            ("/home/u/.claude/skills", "/home/u/.claude/skills"),
            ("/srv/shared-skills", "/srv/shared-skills"),
            ("/home/u/claude", "/home/u/claude"),
            (".", "."),
        ] {
            assert_eq!(
                skills_dir_named(PathBuf::from(named)),
                Path::new(meant),
                "{named}"
            );
        }
    }

    #[test]
    fn install_replaces_a_planted_symlink_instead_of_following_it() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, "keep").unwrap();
        std::fs::create_dir_all(dir.path().join("multiplex")).unwrap();
        symlink(&victim, skill_in(dir.path())).unwrap();
        install(dir.path()).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        assert_eq!(
            std::fs::read_to_string(skill_in(dir.path())).unwrap(),
            SKILL_MD
        );
    }

    #[test]
    fn install_writes_into_a_named_skill_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = install(dir.path()).unwrap();
        assert_eq!(path, skill_in(dir.path()));
        assert_eq!(std::fs::read_to_string(path).unwrap(), SKILL_MD);
    }

    #[test]
    fn every_directory_gets_its_own_copy() {
        let dir = tempfile::tempdir().unwrap();
        let dirs = [dir.path().join("agents"), dir.path().join("claude")];
        let answers = install_all(&dirs);
        for (skills_dir, answer) in dirs.iter().zip(answers) {
            assert_eq!(answer.unwrap(), skill_in(skills_dir));
            assert_eq!(
                std::fs::read_to_string(skill_in(skills_dir)).unwrap(),
                SKILL_MD
            );
            assert!(!is_symlink(&skills_dir.join("multiplex")));
        }
    }

    /// What a skill manager leaves behind: the second directory's skill is
    /// a link to the first's. Whichever comes first in the list.
    #[test]
    fn a_skill_linked_to_one_written_in_the_same_call_counts_as_installed() {
        for linked_first in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let real = dir.path().join("agents");
            let linked = dir.path().join("claude");
            std::fs::create_dir_all(real.join("multiplex")).unwrap();
            std::fs::create_dir_all(&linked).unwrap();
            symlink(real.join("multiplex"), linked.join("multiplex")).unwrap();

            let dirs = if linked_first {
                [linked.clone(), real.clone()]
            } else {
                [real.clone(), linked.clone()]
            };
            let answers = install_all(&dirs);
            for (skills_dir, answer) in dirs.iter().zip(answers) {
                assert_eq!(answer.unwrap(), skill_in(skills_dir));
            }
            assert!(is_symlink(&linked.join("multiplex")), "the link is kept");
            assert_eq!(
                std::fs::read_to_string(skill_in(&linked)).unwrap(),
                SKILL_MD
            );
        }
    }

    #[test]
    fn a_skill_linked_somewhere_else_is_refused_and_the_rest_still_install() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let linked = dir.path().join("claude");
        std::fs::create_dir_all(&linked).unwrap();
        symlink(&elsewhere, linked.join("multiplex")).unwrap();
        let plain = dir.path().join("agents");

        let mut answers = install_all(&[linked.clone(), plain.clone()]);
        assert_eq!(answers.pop().unwrap().unwrap(), skill_in(&plain));
        let refusal = answers.pop().unwrap().unwrap_err().to_string();
        assert!(refusal.contains("is a symlink"), "{refusal}");
        assert!(!elsewhere.join("SKILL.md").exists());
    }

    /// `~/.claude/skills` itself linked to `~/.agents/skills`: one directory
    /// under two names, written twice with the same bytes.
    #[test]
    fn two_names_for_one_skills_directory_both_install() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("agents");
        std::fs::create_dir_all(&real).unwrap();
        let alias = dir.path().join("claude");
        symlink(&real, &alias).unwrap();
        let answers = install_all(&[real.clone(), alias.clone()]);
        assert!(answers.iter().all(Result::is_ok));
        assert_eq!(std::fs::read_to_string(skill_in(&alias)).unwrap(), SKILL_MD);
    }
}
