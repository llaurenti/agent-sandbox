"""Symlink-safe workspace inspector, git anti-tamper, state materializer, and attestation store."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Mapping
from pathlib import Path

from agent_sandbox.domain import (
    MAX_MASK_ENTRIES, BindMount, GitWorktreeInfo, MaterializedState, PolicyError,
    SandboxPlan, SandboxPolicy, SecurityPolicyError, VerifyAttestation, WorkspaceFacts,
    validate_allow_var, validate_env_value, validate_env_var_name,
)

SANITIZED_GIT_CONFIG = (
    "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n"
    "\tbare = false\n\thooksPath = /dev/null\n\tfsmonitor = false\n"
)
SAFE_BASE_ENV: tuple[tuple[str, str], ...] = (
    ("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
    ("HOME", "/tmp/sandbox-home"), ("TMPDIR", "/tmp"),
    ("LANG", "C.UTF-8"), ("LC_ALL", "C.UTF-8"), ("TERM", "xterm"),
)
GIT_SAFETY_ENV: tuple[tuple[str, str], ...] = (
    ("GIT_OPTIONAL_LOCKS", "0"), ("GIT_CONFIG_COUNT", "3"),
    ("GIT_CONFIG_KEY_0", "core.hooksPath"), ("GIT_CONFIG_VALUE_0", "/dev/null"),
    ("GIT_CONFIG_KEY_1", "core.fsmonitor"), ("GIT_CONFIG_VALUE_1", "false"),
    ("GIT_CONFIG_KEY_2", "safe.directory"), ("GIT_CONFIG_VALUE_2", "/workspace"),
)

_MAX_GITFILE_BYTES = 4096
_WORKTREE_NAME_RE = re.compile(r"\A[A-Za-z0-9._-]{1,128}\Z")
_ATTESTATION_FILENAME = "verify-attestation.json"
_ENV_TEMPLATE_FILES = frozenset({".env.example", ".env.template", ".env.sample"})
_EXACT_SECRET_FILES = frozenset(
    {".env", ".npmrc", ".netrc", ".git-credentials", ".pypirc", "id_rsa", "id_ed25519", ".mcp.json"}
)
_MASKED_DIR_NAMES = frozenset({".claude", ".cursor", ".gemini", ".codex", ".agents", ".aws"})


def _is_secret_file_name(name: str) -> bool:
    lower = name.lower()
    return lower not in _ENV_TEMPLATE_FILES and (
        lower in _EXACT_SECRET_FILES
        or lower.startswith((".env.", "id_rsa", "id_ed25519"))
        or lower.endswith((".pem", ".key"))
    )


def _lstat_or_none(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise SecurityPolicyError(f"Cannot inspect path {path}: {exc}") from exc


def _reject_symlink(path: Path, st: os.stat_result, label: str) -> None:
    if stat.S_ISLNK(st.st_mode):
        raise SecurityPolicyError(f"{label} must not be a symlink: {path}")


def _validate_optional_git_entry(path: Path, label: str, *, want_dir: bool) -> bool:
    st = _lstat_or_none(path)
    if st is None:
        return False
    _reject_symlink(path, st, label)
    if not (stat.S_ISDIR(st.st_mode) if want_dir else stat.S_ISREG(st.st_mode)):
        raise SecurityPolicyError(f"{label} must be a {'directory' if want_dir else 'regular file'}: {path}")
    return True


def _validate_worktree_name(name: str) -> str:
    if name in {".", ".."} or not _WORKTREE_NAME_RE.fullmatch(name):
        raise SecurityPolicyError(f"Invalid Git worktree name: {name!r}")
    return name


def _read_single_line_file(path: Path, label: str) -> str:
    st = _lstat_or_none(path)
    if st is None:
        raise SecurityPolicyError(f"Missing required {label}: {path}")
    _reject_symlink(path, st, label)
    if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_GITFILE_BYTES:
        raise SecurityPolicyError(f"{label} must be a regular file <= {_MAX_GITFILE_BYTES} bytes: {path}")
    try:
        with path.open("rb") as fh:
            raw = fh.read(_MAX_GITFILE_BYTES + 1)
    except OSError as exc:
        raise SecurityPolicyError(f"Cannot read {label} {path}: {exc}") from exc
    if len(raw) > _MAX_GITFILE_BYTES or b"\x00" in raw:
        raise SecurityPolicyError(f"Invalid {label} content (size or NUL): {path}")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SecurityPolicyError(f"{label} is not valid UTF-8: {path}") from exc
    lines = text.splitlines()
    if "\r" in text or len(lines) != 1 or not lines[0].strip():
        raise SecurityPolicyError(f"{label} must contain a single non-empty LF line: {path}")
    return lines[0]


def _inspect_worktree(resolved_project: Path, git_file: Path) -> GitWorktreeInfo:
    line = _read_single_line_file(git_file, ".git worktree pointer")
    if not line.startswith("gitdir: "):
        raise SecurityPolicyError(f"Malformed .git worktree file: {git_file}")
    raw_target = line[len("gitdir: ") :].strip()
    if not raw_target or ".." in Path(raw_target).parts:
        raise SecurityPolicyError(f"Invalid or traversing .git gitdir: {raw_target!r}")

    target_path = Path(raw_target)
    candidate = target_path if target_path.is_absolute() else (resolved_project / target_path)
    if not _check_existing_dir(candidate, "worktree gitdir"):
        raise SecurityPolicyError(f"Worktree gitdir does not exist: {candidate}")

    wt_gitdir = candidate.resolve(strict=True)
    wt_name = _validate_worktree_name(wt_gitdir.name)
    commondir_raw = _read_single_line_file(wt_gitdir / "commondir", "worktree commondir").strip()
    common_candidate = Path(commondir_raw) if Path(commondir_raw).is_absolute() else (wt_gitdir / commondir_raw)
    try:
        common_dir = common_candidate.resolve(strict=True)
    except OSError as exc:
        raise SecurityPolicyError(f"Cannot resolve worktree commondir: {exc}") from exc
    if not common_dir.is_dir():
        raise SecurityPolicyError(f"Worktree commondir is not a directory: {common_dir}")

    worktrees_dir = common_dir / "worktrees"
    if not _check_existing_dir(worktrees_dir, "worktrees directory") or wt_gitdir.parent != worktrees_dir.resolve(strict=True):
        raise SecurityPolicyError(f"Worktree gitdir {wt_gitdir} must be under {worktrees_dir}")

    return GitWorktreeInfo(
        worktree_name=wt_name, worktree_gitdir=wt_gitdir, common_dir=common_dir,
        has_hooks=_validate_optional_git_entry(common_dir / "hooks", "common .git/hooks", want_dir=True),
        has_config=_validate_optional_git_entry(common_dir / "config", "common .git/config", want_dir=False),
        has_backptr_gitdir=_validate_optional_git_entry(wt_gitdir / "gitdir", "worktree gitdir backptr", want_dir=False),
    )


def _verify_no_symlink_ancestors(resolved_project: Path, rel_path: Path) -> None:
    current = resolved_project
    for part in rel_path.parts:
        current = current / part
        st = _lstat_or_none(current)
        if st is None:
            raise SecurityPolicyError(f"Masked target disappeared during scan: {current}")
        _reject_symlink(current, st, "masked path or ancestor")
    try:
        resolved_target = (resolved_project / rel_path).resolve(strict=True)
    except OSError as exc:
        raise SecurityPolicyError(f"Cannot resolve masked target {rel_path}: {exc}") from exc
    if not resolved_target.is_relative_to(resolved_project):
        raise SecurityPolicyError(f"Masked target escapes project_dir: {rel_path}")


def _scan_masks(resolved_project: Path, *, mask_env_files: bool) -> tuple[tuple[Path, ...], tuple[Path, ...]]:
    masked_files: list[Path] = []
    masked_dirs: list[Path] = []

    for dirpath_str, dirnames, filenames in os.walk(resolved_project, topdown=True, followlinks=False):
        dirpath = Path(dirpath_str)
        is_root = dirpath == resolved_project
        keep_dirs: list[str] = []

        for dname in sorted(dirnames):
            if is_root and dname == ".git":
                continue
            entry = dirpath / dname
            st = _lstat_or_none(entry)
            if st is None:
                continue
            if stat.S_ISLNK(st.st_mode):
                if dname.lower() in _MASKED_DIR_NAMES or (mask_env_files and _is_secret_file_name(dname)):
                    raise SecurityPolicyError(f"Masked target must not be a symlink: {entry}")
                continue
            if dname.lower() in _MASKED_DIR_NAMES:
                rel = entry.relative_to(resolved_project)
                _verify_no_symlink_ancestors(resolved_project, rel)
                masked_dirs.append(rel)
            elif dname != ".git":
                keep_dirs.append(dname)
        dirnames[:] = keep_dirs

        for fname in sorted(filenames):
            if is_root and fname == ".git":
                continue
            is_dir_target = fname.lower() in _MASKED_DIR_NAMES
            is_file_target = mask_env_files and _is_secret_file_name(fname)
            if not is_dir_target and not is_file_target:
                continue
            entry = dirpath / fname
            st = _lstat_or_none(entry)
            if st is None:
                continue
            _reject_symlink(entry, st, "masked entry")
            if is_file_target:
                if not stat.S_ISREG(st.st_mode):
                    raise SecurityPolicyError(f"Secret mask target must be a regular file: {entry}")
                rel = entry.relative_to(resolved_project)
                _verify_no_symlink_ancestors(resolved_project, rel)
                masked_files.append(rel)

        if len(masked_files) + len(masked_dirs) > MAX_MASK_ENTRIES:
            raise PolicyError(f"Masked entries exceed cap of {MAX_MASK_ENTRIES}")

    masked_files.sort(key=lambda p: p.as_posix())
    masked_dirs.sort(key=lambda p: p.as_posix())
    return tuple(masked_files), tuple(masked_dirs)


def filter_host_env(policy: SandboxPolicy, host_env: Mapping[str, str]) -> dict[str, str]:
    """Filter host environment through clean-slate allowlist and value validation (I5)."""
    return {
        checked: validate_env_value(checked, host_env[checked])
        for var_name in policy.allow_vars
        if (checked := validate_allow_var(var_name)) in host_env
    }


def format_env_file(env_values: Mapping[str, str]) -> str:
    """Validate and serialize env key-value pairs for --env-file (I5)."""
    lines = [
        f"{validate_env_var_name(k)}={validate_env_value(k, env_values[k])}"
        for k in sorted(env_values)
    ]
    return ("\n".join(lines) + "\n") if lines else ""


def build_workspace_mounts(facts: WorkspaceFacts, state_dir: Path) -> tuple[BindMount, ...]:
    """Build deterministic parent-before-child bind mounts for /workspace, git, policy, and masks."""
    mounts: list[BindMount] = [
        BindMount(source=facts.project_dir, target="/workspace", read_only=False),
        BindMount(source=state_dir / "policy.toml", target="/run/sandbox-policy/policy.toml", read_only=True),
    ]
    if facts.git_mode == "repo" and facts.git_dir is not None:
        mounts.append(BindMount(source=facts.git_dir, target="/workspace/.git", read_only=True))
        if facts.git_has_hooks:
            mounts.append(BindMount(source=state_dir / "empty-dir", target="/workspace/.git/hooks", read_only=True))
        if facts.git_has_config:
            mounts.append(BindMount(source=state_dir / "git-config", target="/workspace/.git/config", read_only=True))
    elif facts.git_mode == "worktree" and facts.worktree is not None:
        wt = facts.worktree
        wt_dst = f"/run/sandbox-git/common/worktrees/{wt.worktree_name}"
        mounts.append(BindMount(source=wt.common_dir, target="/run/sandbox-git/common", read_only=True))
        if wt.has_hooks:
            mounts.append(BindMount(source=state_dir / "empty-dir", target="/run/sandbox-git/common/hooks", read_only=True))
        if wt.has_config:
            mounts.append(BindMount(source=state_dir / "git-config", target="/run/sandbox-git/common/config", read_only=True))
        mounts.append(BindMount(source=state_dir / "worktrees-mask", target="/run/sandbox-git/common/worktrees", read_only=True))
        mounts.append(BindMount(source=wt.worktree_gitdir, target=wt_dst, read_only=True))
        if wt.has_backptr_gitdir:
            mounts.append(BindMount(source=state_dir / "worktree-backptr", target=f"{wt_dst}/gitdir", read_only=True))
        mounts.append(BindMount(source=state_dir / "worktree-gitfile", target="/workspace/.git", read_only=True))

    mounts.extend(BindMount(source=state_dir / "empty-file", target=f"/workspace/{r.as_posix()}", read_only=True) for r in facts.masked_files)
    mounts.extend(BindMount(source=state_dir / "empty-dir", target=f"/workspace/{r.as_posix()}", read_only=True) for r in facts.masked_dirs)
    return tuple(mounts)


def _write_file_atomic(path: Path, content: str, mode: int) -> None:
    st = _lstat_or_none(path)
    if st is not None:
        _reject_symlink(path, st, f"state file {path.name}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _make_tree_writable(root: Path) -> None:
    if not root.exists():
        return
    os.chmod(root, 0o700)
    for dirpath_str, dirnames, _ in os.walk(root, topdown=True, followlinks=False):
        dirpath = Path(dirpath_str)
        os.chmod(dirpath, 0o700)
        for dname in dirnames:
            sub = dirpath / dname
            st = _lstat_or_none(sub)
            if st is not None and not stat.S_ISLNK(st.st_mode) and stat.S_ISDIR(st.st_mode):
                os.chmod(sub, 0o700)


def _prepare_readonly_dir(path: Path, *, subdirs: tuple[str, ...] = ()) -> None:
    st = _lstat_or_none(path)
    if st is not None:
        _reject_symlink(path, st, f"state directory {path.name}")
        if not stat.S_ISDIR(st.st_mode):
            raise SecurityPolicyError(f"Expected directory at {path}")
        _make_tree_writable(path)
        shutil.rmtree(path)
    path.mkdir(mode=0o700)
    for sub in subdirs:
        slot = path / sub
        slot.mkdir(mode=0o700)
        os.chmod(slot, 0o555)
    os.chmod(path, 0o555)


def _check_existing_dir(path: Path, label: str) -> bool:
    st = _lstat_or_none(path)
    if st is None:
        return False
    _reject_symlink(path, st, label)
    if not stat.S_ISDIR(st.st_mode):
        raise SecurityPolicyError(f"{label} is not a directory: {path}")
    return True


class WorkspaceFsAdapter:
    """WorkspaceInspectorPort implementation using stdlib filesystem primitives."""

    def inspect(self, project_dir: Path, policy: SandboxPolicy) -> WorkspaceFacts:
        """Inspect project_dir read-only for git metadata, secret files, and harness directories."""
        try:
            resolved_project = project_dir.resolve(strict=True)
        except OSError as exc:
            raise PolicyError(f"Invalid project_dir {project_dir}: {exc}") from exc
        if not resolved_project.is_dir():
            raise PolicyError(f"project_dir is not a directory: {project_dir}")

        git_mode, git_dir, git_has_hooks, git_has_config, worktree = "none", None, False, False, None
        git_entry = resolved_project / ".git"
        git_st = _lstat_or_none(git_entry)
        if git_st is not None:
            _reject_symlink(git_entry, git_st, ".git")
            if stat.S_ISDIR(git_st.st_mode):
                git_mode, git_dir = "repo", git_entry
                git_has_hooks = _validate_optional_git_entry(git_entry / "hooks", ".git/hooks", want_dir=True)
                git_has_config = _validate_optional_git_entry(git_entry / "config", ".git/config", want_dir=False)
            elif stat.S_ISREG(git_st.st_mode):
                git_mode = "worktree"
                worktree = _inspect_worktree(resolved_project, git_entry)
                git_dir, git_has_hooks, git_has_config = worktree.worktree_gitdir, worktree.has_hooks, worktree.has_config
            else:
                raise SecurityPolicyError(f"Unsupported .git entry type: {git_entry}")

        masked_files, masked_dirs = _scan_masks(resolved_project, mask_env_files=policy.mask_env_files)
        return WorkspaceFacts(
            project_dir=resolved_project, git_mode=git_mode, git_dir=git_dir,
            git_has_hooks=git_has_hooks, git_has_config=git_has_config, worktree=worktree,
            masked_files=masked_files, masked_dirs=masked_dirs,
        )

    def materialize_state(
        self, state_dir: Path, plan: SandboxPlan, *,
        squid_conf: str | None, env_values: dict[str, str], policy_toml: str,
    ) -> MaterializedState:
        """Materialize 0700 host-side state artifacts without ever mutating project_dir."""
        resolved_project = plan.project_dir.resolve(strict=True)
        _check_existing_dir(state_dir, "state_dir")
        if state_dir.resolve(strict=False).is_relative_to(resolved_project):
            raise SecurityPolicyError(f"state_dir must stay outside project_dir: {state_dir}")
        state_dir.mkdir(parents=True, exist_ok=True)
        resolved_state = state_dir.resolve(strict=True)
        if resolved_state.is_relative_to(resolved_project):
            raise SecurityPolicyError(f"state_dir must stay outside project_dir: {resolved_state}")
        os.chmod(resolved_state, 0o700)

        policy_file, empty_file = resolved_state / "policy.toml", resolved_state / "empty-file"
        empty_dir, env_file = resolved_state / "empty-dir", resolved_state / "workload.env"
        _write_file_atomic(policy_file, policy_toml, 0o444)
        _write_file_atomic(empty_file, "", 0o444)
        _prepare_readonly_dir(empty_dir)
        _write_file_atomic(env_file, format_env_file(env_values), 0o600)

        git_config = worktrees_mask_dir = worktree_gitfile = worktree_backptr = None
        if plan.workspace.git_mode in {"repo", "worktree"}:
            git_config = resolved_state / "git-config"
            _write_file_atomic(git_config, SANITIZED_GIT_CONFIG, 0o444)
        if plan.workspace.git_mode == "worktree":
            wt = plan.workspace.worktree
            if wt is None:
                raise SecurityPolicyError("Worktree git_mode requires GitWorktreeInfo")
            wt_name = _validate_worktree_name(wt.worktree_name)
            worktrees_mask_dir = resolved_state / "worktrees-mask"
            _prepare_readonly_dir(worktrees_mask_dir, subdirs=(wt_name,))
            worktree_gitfile = resolved_state / "worktree-gitfile"
            _write_file_atomic(worktree_gitfile, f"gitdir: /run/sandbox-git/common/worktrees/{wt_name}\n", 0o444)
            if wt.has_backptr_gitdir:
                worktree_backptr = resolved_state / "worktree-backptr"
                _write_file_atomic(worktree_backptr, "/workspace/.git\n", 0o444)

        squid_conf_path = (resolved_state / "squid.conf") if squid_conf is not None else None
        if squid_conf_path is not None and squid_conf is not None:
            _write_file_atomic(squid_conf_path, squid_conf, 0o444)

        return MaterializedState(
            state_dir=resolved_state, policy_file=policy_file, empty_file=empty_file,
            empty_dir=empty_dir, env_file=env_file, git_config=git_config,
            worktrees_mask_dir=worktrees_mask_dir, worktree_gitfile=worktree_gitfile,
            worktree_backptr=worktree_backptr, squid_conf=squid_conf_path,
        )

    def cleanup_state(self, state_dir: Path) -> None:
        """Idempotently remove ephemeral per-sandbox state_dir (restoring perms on 0555 masks)."""
        if not _check_existing_dir(state_dir, "state_dir"):
            return
        _make_tree_writable(state_dir)
        shutil.rmtree(state_dir)

    def read_attestation(self, var_dir: Path) -> VerifyAttestation | None:
        """Read and validate persisted verify attestation, returning None if missing or invalid."""
        att_path = var_dir / _ATTESTATION_FILENAME
        st = _lstat_or_none(att_path)
        if st is None or stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return None
        try:
            raw = json.loads(att_path.read_text(encoding="utf-8"))
            return VerifyAttestation.from_dict(raw) if isinstance(raw, dict) else None
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, PolicyError, TypeError):
            return None

    def write_attestation(self, var_dir: Path, attestation: VerifyAttestation) -> Path:
        """Persist verify-attestation.json with mode 0600 inside var_dir."""
        var_st = _lstat_or_none(var_dir)
        if var_st is not None:
            _reject_symlink(var_dir, var_st, "var_dir")
        var_dir.mkdir(parents=True, exist_ok=True)
        att_path = var_dir / _ATTESTATION_FILENAME
        _write_file_atomic(att_path, json.dumps(attestation.to_dict(), indent=2, sort_keys=True) + "\n", 0o600)
        return att_path

    def clear_attestation(self, var_dir: Path) -> None:
        """Idempotently remove verify-attestation.json."""
        (var_dir / _ATTESTATION_FILENAME).unlink(missing_ok=True)


__all__ = [
    "GIT_SAFETY_ENV", "SAFE_BASE_ENV", "SANITIZED_GIT_CONFIG",
    "WorkspaceFsAdapter", "build_workspace_mounts", "filter_host_env", "format_env_file",
]
