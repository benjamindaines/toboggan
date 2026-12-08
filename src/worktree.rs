// RAII guard over a linked git work tree. The tree is created on construction and removed when the
// guard is dropped, so a run that exits for any reason — normal, error, or panic — leaves no linked
// tree behind. A pre-existing tree at the same path is force-removed on construction (see
// `git::worktree_add`), so an interrupted prior run self-heals without a stored cleanup record.

use anyhow::Result;
use std::path::{Path, PathBuf};

use crate::git;

/// A linked work tree that is removed on drop (unless made with `keep`).
pub struct Worktree {
    repo: PathBuf,
    path: PathBuf,
    /// Left in place on drop, for the next job to reset instead of checking out again.
    kept: bool,
    /// The job's entry in the active-job registry (`toboggan build-safe`); dropped after the tree
    /// is removed, since fields drop after `Drop::drop` runs.
    _active: Option<crate::active::Guard>,
}

impl Worktree {
    /// Create a detached work tree at `path`, checked out at `at`.
    pub fn create(repo: &Path, path: &Path, at: &str) -> Result<Self> {
        // Registered before the checkout, which for a kernel takes a while and is the first thing
        // a reset of the repository would disturb. A registry that cannot be written does not stop
        // the job.
        let active = crate::active::register(repo, path).ok();
        git::worktree_add(repo, path, at)?;
        Ok(Worktree {
            repo: repo.to_path_buf(),
            path: path.to_path_buf(),
            kept: false,
            _active: active,
        })
    }

    /// A work tree at `path` that outlives the job: an existing one is reset to `at` (only files
    /// that differ are rewritten, so their timestamps, and an incremental build over them, stay
    /// valid); otherwise one is checked out. It is not removed on drop. A full kernel checkout is
    /// about a gigabyte and touches every file's timestamp, which makes the next build a full one.
    pub fn keep(repo: &Path, path: &Path, at: &str) -> Result<Self> {
        let active = crate::active::register(repo, path).ok();
        let usable = path.join(".git").exists()
            && git::git_out(path, &["rev-parse", "--is-inside-work-tree"]).is_ok();
        if usable && git::reset_to(path, at).is_ok() {
            // `reset --hard` moves the detached HEAD with it.
        } else {
            git::worktree_add(repo, path, at)?;
        }
        Ok(Worktree {
            repo: repo.to_path_buf(),
            path: path.to_path_buf(),
            kept: true,
            _active: active,
        })
    }

    /// The work tree's path, used as the build command's working directory.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Worktree {
    fn drop(&mut self) {
        if self.kept {
            return;
        }
        git::worktree_remove(&self.repo, &self.path);
    }
}
