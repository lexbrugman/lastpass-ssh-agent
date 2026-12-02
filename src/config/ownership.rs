//! Whose a file is: who could have written what it says.

use std::path::Path;

/// Who can write a file: its owner, and what its mode grants everyone else.
pub struct Writers {
    owner: u32,
    mode: u32,
}

/// Why a file may hold what someone other than the user wrote.
#[derive(Debug, PartialEq, Eq)]
pub enum Untrusted {
    /// It belongs to this uid, which is neither the user nor root.
    Owner(u32),
    /// Its permission bits, which let group or others write it.
    Mode(u32),
}

impl Untrusted {
    /// What to tell the user about the file at `path`, and what to do. Not
    /// the permissions to put right: whoever could write it may have, and
    /// may still hold it open, which no `chmod` takes back — so what it says
    /// wants reading, and then a new file in its place.
    pub fn said_of(&self, path: &Path) -> String {
        let path = path.display();
        let why = match self {
            Self::Owner(owner) => format!("is owned by uid {owner}, not by you or root"),
            Self::Mode(mode) => format!("can be written by group or others (mode {mode:o})"),
        };
        format!(
            "{path} {why}, and it names the programs the agent runs — check what it says, \
             then replace it with a copy of your own that only you can write"
        )
    }
}

impl Writers {
    /// Why this file may hold what someone other than `user` wrote, if it may.
    ///
    /// The config chooses `lpass_path`, which is fed the master password, and
    /// `askpass`, which is run to answer for the user — so a file another
    /// account can write is that account running programs as this one. The
    /// rule is the one `ssh` holds its own config to: owned by the user or by
    /// root, and writable by nobody else. Root, because a managed machine's
    /// config is root's to install; and nothing stands in root's way in any
    /// case.
    pub const fn someone_other_than(&self, user: u32) -> Option<Untrusted> {
        if self.owner != user && self.owner != 0 {
            return Some(Untrusted::Owner(self.owner));
        }
        if self.mode & 0o022 != 0 {
            return Some(Untrusted::Mode(self.mode & 0o7777));
        }
        None
    }
}

/// A file opened for reading, with who can write it — taken from the open
/// file, so what is judged is what will be read, and not a file put in its
/// place since. A symlink is followed: the file it leads to is the one that
/// was written.
pub fn open_with_writers(path: &Path) -> std::io::Result<(std::fs::File, Writers)> {
    use std::os::unix::fs::MetadataExt as _;
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    let writers = Writers {
        owner: meta.uid(),
        mode: meta.mode(),
    };
    Ok((file, writers))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn who_may_have_written_a_file_is_its_owner_and_whoever_its_mode_lets() {
        let writers = |owner, mode| Writers { owner, mode };
        // the user's own, or root's, and nobody else's to write
        assert_eq!(writers(501, 0o100_644).someone_other_than(501), None);
        assert_eq!(writers(501, 0o100_600).someone_other_than(501), None);
        assert_eq!(writers(0, 0o100_444).someone_other_than(501), None);

        assert_eq!(
            writers(502, 0o100_600).someone_other_than(501),
            Some(Untrusted::Owner(502))
        );
        assert_eq!(
            writers(501, 0o100_664).someone_other_than(501),
            Some(Untrusted::Mode(0o664))
        );
        assert_eq!(
            writers(501, 0o100_646).someone_other_than(501),
            Some(Untrusted::Mode(0o646))
        );
        // root's own file is no safer for being writable by everyone
        assert_eq!(
            writers(0, 0o100_666).someone_other_than(501),
            Some(Untrusted::Mode(0o666))
        );
    }

    #[test]
    fn a_config_not_to_be_trusted_says_why_and_what_to_do() {
        let path = Path::new("/home/me/.config/lastpass-ssh-agent/config.toml");
        assert_eq!(
            Untrusted::Owner(502).said_of(path),
            "/home/me/.config/lastpass-ssh-agent/config.toml is owned by uid 502, not by you \
             or root, and it names the programs the agent runs — check what it says, then \
             replace it with a copy of your own that only you can write"
        );
        assert_eq!(
            Untrusted::Mode(0o664).said_of(path),
            "/home/me/.config/lastpass-ssh-agent/config.toml can be written by group or \
             others (mode 664), and it names the programs the agent runs — check what it \
             says, then replace it with a copy of your own that only you can write"
        );
    }
}
