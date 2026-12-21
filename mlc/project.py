"""Project-manifest loading and conservative incremental build caching."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import re
import shutil
import sys
from typing import Any, Iterable, List, Optional, Sequence, Tuple

from . import resources

try:
    import tomllib
except ImportError:  # pragma: no cover - Python 3.11+ is supported.
    tomllib = None  # type: ignore[assignment]


class ProjectError(ValueError):
    """Raised when a project manifest or incremental cache is invalid."""


@dataclass(frozen=True)
class ProjectBuild:
    """Validated project configuration carried through compilation and caching."""

    manifest: Path
    cache_dir: Path
    incremental: bool
    expanded_args: Tuple[str, ...]
    # Populated by fingerprint(); the list may change on a frozen build config.
    # It lets a cache hit restore runtime dependencies without reparsing
    # ordinary source-only projects.
    native_inputs: List[str] = field(default_factory=list, compare=False)
    resources: Tuple[Tuple[str, bytes], ...] = ()
    metadata: tuple[tuple[str, str], ...] = ()

    @property
    def state_path(self) -> Path:
        """Return the digest metadata path inside the project cache."""

        return self.cache_dir / "build.state"

    @property
    def artifact_path(self) -> Path:
        """Return the legacy pre-1.1 executable-cache path."""

        return self.cache_dir / "build.exe"

    def artifact_path_for(self, digest: str) -> Path:
        """Return the content-addressed executable path for ``digest``."""

        return self.cache_dir / f"build.{digest}.exe"


_KEYS = {
    "entry", "input", "output", "include", "import_paths", "subsystem",
    "target", "object_pipeline", "incremental", "cache_dir", "compiler_args",
}


_VERSION_FIELDS = {
    "name": "ProductName",
    "description": "FileDescription",
    "version": "FileVersion",
    "copyright": "LegalCopyright",
}


def _version_metadata(value: Any) -> tuple[tuple[str, str], ...]:
    if not isinstance(value, dict):
        raise ProjectError("project metadata must be a [metadata] table")
    for key, item in value.items():
        if key not in _VERSION_FIELDS:
            raise ProjectError(f"unknown metadata field: {key}")
        if not isinstance(item, str) or "\0" in item:
            raise ProjectError(f"metadata field '{key}' must be a string without NUL characters")
    return tuple((_VERSION_FIELDS[key], value[key]) for key in _VERSION_FIELDS if value.get(key))


def _path(base: Path, value: Any, field: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise ProjectError(f"project field '{field}' must be a non-empty string")
    p = Path(value)
    if not p.is_absolute():
        p = base / p
    return p.resolve()


def _string_list(value: Any, field: str) -> List[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise ProjectError(f"project field '{field}' must be an array of strings")
    return list(value)


def _define_args(value: Any) -> List[str]:
    """Convert a TOML defines table into deterministic typed CLI arguments."""
    if value is None:
        return []
    if not isinstance(value, dict):
        raise ProjectError("project defines must be a table")
    result: List[str] = []
    for name in sorted(value):
        if not isinstance(name, str) or not name or not (name[0].isalpha() or name[0] == "_") or not all(
                ch.isalnum() or ch == "_" for ch in name):
            raise ProjectError(f"invalid compile definition name: {name!r}")
        item = value[name]
        if isinstance(item, bool):
            encoded = "true" if item else "false"
        elif isinstance(item, int):
            encoded = str(item)
        elif isinstance(item, str):
            encoded = '"' + item.replace("\\", "\\\\").replace('"', '\\"') + '"'
        else:
            raise ProjectError(f"compile definition {name} must be bool, int, or string")
        result.extend(["-D", f"{name}={encoded}"])
    return result


def _project_resources(table, base, output):
    if not isinstance(table, dict) or len(table) > resources.MAX_COUNT:
        raise ProjectError("resources must be a table with at most 4096 entries")
    remaining = resources.MAX_BYTES
    result = []
    for name, value in sorted(table.items()):
        if not resources.NAME.fullmatch(name):
            raise ProjectError(f"invalid resource name: {name!r}")
        if isinstance(value, str) and "\0" in value:
            raise ProjectError(f"invalid resource path for {name}")
        path = _path(base, value, "resources")
        if output == path or not path.is_file():
            raise ProjectError(f"invalid resource input: {path}")
        try:
            with path.open("rb") as source:
                size = os.fstat(source.fileno()).st_size
                if size > remaining:
                    raise ProjectError("embedded resources exceed 256 MiB")
                data = source.read(size + 1)
                if len(data) != size:
                    raise ProjectError(f"resource changed while reading: {name}")
        except OSError as exc:
            raise ProjectError(f"cannot read resource {name}: {exc}") from exc
        remaining -= len(data)
        result.append((name, data))
    return tuple(result)


def expand_project_args(argv: Sequence[str]) -> tuple[List[str], Optional[ProjectBuild]]:
    """Expand ``--project FILE`` into the ordinary compiler command line."""
    raw = list(argv)
    if len(raw) < 2 or raw[1] != "--project":
        return raw, None
    if len(raw) < 3 or not raw[2]:
        raise ProjectError("--project expects a TOML manifest path")
    if tomllib is None:
        raise ProjectError("project manifests require Python 3.11 or newer")

    manifest = Path(raw[2]).resolve()
    if not manifest.is_file():
        raise ProjectError(f"project manifest not found: {manifest}")
    try:
        parsed = tomllib.loads(manifest.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ProjectError(f"invalid project manifest: {exc}") from exc
    cfg = parsed.get("project", {k: v for k, v in parsed.items() if k not in ("resources", "metadata")})
    if not isinstance(cfg, dict):
        raise ProjectError("project manifest must contain a [project] table")
    unknown = sorted(set(cfg) - _KEYS)
    if unknown:
        raise ProjectError("unknown project field(s): " + ", ".join(unknown))

    metadata = _version_metadata(parsed.get("metadata", {}))
    base = manifest.parent
    entry = _path(base, cfg.get("entry", cfg.get("input")), "entry")
    output = _path(base, cfg.get("output"), "output")
    includes = _string_list(cfg.get("include", cfg.get("import_paths", [])), "include")
    compiler_args = _string_list(cfg.get("compiler_args", []), "compiler_args")
    top_level_defines = parsed.get("defines")
    define_args = _define_args(top_level_defines)
    incremental = cfg.get("incremental", True)
    object_pipeline_set = "object_pipeline" in cfg
    object_pipeline = cfg.get("object_pipeline", False)
    if not isinstance(incremental, bool):
        raise ProjectError("project field 'incremental' must be a boolean")
    if not isinstance(object_pipeline, bool):
        raise ProjectError("project field 'object_pipeline' must be a boolean")

    expanded = [raw[0], str(entry), str(output)]
    for item in includes:
        expanded.extend(["-I", str(_path(base, item, "include"))])
    subsystem = cfg.get("subsystem")
    if subsystem is not None:
        if not isinstance(subsystem, str):
            raise ProjectError("project field 'subsystem' must be a string")
        expanded.extend(["--subsystem", subsystem])
    target = cfg.get("target")
    if target is not None:
        if not isinstance(target, str):
            raise ProjectError("project field 'target' must be a string")
        expanded.extend(["--target", target])
    if object_pipeline_set:
        expanded.append("--object-pipeline" if object_pipeline else "--no-object-pipeline")
    expanded.extend(define_args)
    expanded.extend(compiler_args)

    extra = raw[3:]
    if "--no-incremental" in extra:
        incremental = False
        extra = [x for x in extra if x != "--no-incremental"]
    expanded.extend(extra)

    cache_dir = _path(base, cfg.get("cache_dir", ".minilang-cache"), "cache_dir")
    embedded = _project_resources(parsed.get("resources", {}), base, output)
    return expanded, ProjectBuild(manifest, cache_dir, incremental, tuple(expanded[1:]), resources=embedded, metadata=metadata)


def _iter_quoted_imports(source: str) -> Iterable[str]:
    """Yield quoted MiniLang import paths while skipping comments and strings."""

    index = 0
    length = len(source)
    while index < length:
        if source.startswith("//", index):
            newline = source.find("\n", index + 2)
            index = length if newline < 0 else newline + 1
            continue
        if source.startswith("/*", index):
            end = source.find("*/", index + 2)
            index = length if end < 0 else end + 2
            continue
        if source[index] == '"':
            index += 1
            while index < length:
                if source[index] == "\\":
                    index += 2
                    continue
                index += 1
                if source[index - 1] == '"':
                    break
            continue
        if source.startswith("import", index):
            before_ok = index == 0 or not (source[index - 1].isalnum() or source[index - 1] == "_")
            after = index + len("import")
            after_ok = after >= length or not (source[after].isalnum() or source[after] == "_")
            if before_ok and after_ok:
                cursor = after
                while cursor < length:
                    if source[cursor].isspace():
                        cursor += 1
                        continue
                    if source.startswith("//", cursor):
                        newline = source.find("\n", cursor + 2)
                        cursor = length if newline < 0 else newline + 1
                        continue
                    if source.startswith("/*", cursor):
                        end = source.find("*/", cursor + 2)
                        cursor = length if end < 0 else end + 2
                        continue
                    break
                if cursor < length and source[cursor] == '"':
                    cursor += 1
                    value: List[str] = []
                    while cursor < length:
                        char = source[cursor]
                        if char == "\\" and cursor + 1 < length:
                            escaped = source[cursor + 1]
                            value.append({"n": "\n", "r": "\r", "t": "\t"}.get(escaped, escaped))
                            cursor += 2
                            continue
                        if char == '"':
                            yield "".join(value)
                            cursor += 1
                            break
                        value.append(char)
                        cursor += 1
                    index = cursor
                    continue
        index += 1


def _collect_project_files(roots: Iterable[Path], excluded: Path, include_dirs: Sequence[str],
                           output_path: Optional[Path] = None) -> List[Path]:
    """Collect broad roots plus quoted imports which escape those roots."""

    seen: set[str] = set()
    files: List[Path] = []
    excluded_key = os.path.normcase(str(excluded.resolve()))
    output_key = os.path.normcase(str(output_path.resolve())) if output_path is not None else None

    def add_file(path: Path) -> None:
        if not path.is_file():
            return
        resolved = path.resolve()
        key = os.path.normcase(str(resolved))
        if key.startswith(excluded_key + os.sep) or key == output_key or key in seen:
            return
        seen.add(key)
        files.append(resolved)

    for root in roots:
        if root.is_file():
            candidates: Iterable[Path] = [root]
        elif root.is_dir():
            candidates = (path for path in root.rglob("*") if path.suffix.lower() in (".ml", ".ml2", ".dll", ".so"))
        else:
            continue
        for path in candidates:
            add_file(path)

    # Root traversal is intentionally broad for inactive conditional imports.
    # Follow quoted absolute/relative imports as well, because MiniLang permits
    # them to escape both the entry directory and every explicit include root.
    include_roots = [Path(value).resolve() for value in include_dirs]
    scan_index = 0
    while scan_index < len(files):
        importer = files[scan_index]
        scan_index += 1
        if importer.suffix.lower() in (".dll", ".so"):
            # A quoted native library can live outside every traversed root.
            # Follow its dynamic dependencies too, so cache hits never leave
            # an updated transitive DLL/SO out of the deployment directory.
            from .native_module import read_module
            from .errors import CompileError
            try:
                record = read_module(str(importer))
                if (isinstance(record, list) and len(record) == 7
                        and record[:2] == ["MiniLang-native-module", 1]
                        and isinstance(record[6], list) and len(record[6]) == 6
                        and isinstance(record[6][4], list)):
                    for dependency in record[6][4]:
                        if not isinstance(dependency, list) or not dependency or not isinstance(dependency[0], str):
                            continue
                        name = dependency[0]
                        if not name or Path(name).name != name or "/" in name or "\\" in name or "\0" in name:
                            continue
                        add_file(importer.parent / name)
                        for root in include_roots:
                            add_file(root / name)
            except (OSError, ValueError, CompileError):
                pass  # Foreign libraries remain ordinary byte dependencies.
            continue
        try:
            source = importer.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        for requested in _iter_quoted_imports(source):
            requested_path = Path(requested)
            if requested_path.is_absolute() or re.match(r"^[A-Za-z]:[\\/]", requested):
                candidates = [requested_path]
            else:
                candidates = [importer.parent / requested_path]
                candidates.extend(root / requested_path for root in include_roots)
            for candidate in candidates:
                add_file(candidate)
    return files


def _sha256_file(path: Path) -> str:
    """Return a bounded-memory SHA-256 identity for one file."""

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            block = handle.read(1024 * 1024)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest().upper()


def fingerprint(project: ProjectBuild, input_path: str, include_dirs: Sequence[str]) -> str:
    """Hash effective arguments plus all reachable project and compiler sources."""

    h = hashlib.sha256()
    h.update(b"MiniLang-project-cache-v2\0")
    h.update("\0".join(project.expanded_args).encode("utf-8"))
    h.update(project.manifest.read_bytes())
    for key, value in project.metadata:
        h.update(f"\0{key}\0{value}".encode("utf-8"))
    for name, data in project.resources:
        h.update(b"\0resource\0")
        h.update(name.encode("ascii") + b"\0")
        h.update(len(data).to_bytes(4, "little"))
        h.update(data)

    roots = [Path(input_path).resolve().parent, Path(input_path)]
    roots.extend(Path(x) for x in include_dirs)
    output_path = Path(project.expanded_args[1]) if len(project.expanded_args) > 1 else None
    files = sorted(_collect_project_files(roots, project.cache_dir, include_dirs, output_path),
                   key=lambda p: os.path.normcase(str(p)))
    project.native_inputs[:] = [str(path) for path in files if path.suffix.lower() in (".dll", ".so")]
    for path in files:
        h.update(b"\0source\0")
        h.update(os.path.normcase(str(path)).encode("utf-8"))
        h.update(b"\0")
        h.update(path.read_bytes())

    # Compiler changes invalidate project artifacts as well.
    compiler_root = Path(__file__).resolve().parent
    compiler_files = [Path(sys.argv[0]).resolve(), *sorted(compiler_root.rglob("*.py"))]
    compiler_files.append(compiler_root / "native_module_schema.json")
    # The frontend can be overridden beside the input or in the working
    # directory. Whole-build hits must respect that compiler dependency too.
    from .frontend import load_minilang_frontend
    compiler_files.append(Path(load_minilang_frontend(input_path).__file__).resolve())
    for path in compiler_files:
        if path.is_file():
            h.update(b"\0compiler\0")
            h.update(str(path).encode("utf-8"))
            h.update(path.read_bytes())
    return h.hexdigest().upper()


def restore(project: Optional[ProjectBuild], digest: str, output_path: str) -> bool:
    """Restore a checksum-validated, content-addressed cached artifact."""

    if project is None or not project.incremental:
        return False
    try:
        state_lines = project.state_path.read_text(encoding="ascii").splitlines()
        if len(state_lines) != 2 or state_lines[0].strip() != digest:
            return False
        expected_artifact_digest = state_lines[1].strip()
        artifact = project.artifact_path_for(digest)
        if not artifact.is_file() or _sha256_file(artifact) != expected_artifact_digest:
            return False
        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(artifact, output)
        shutil.copymode(artifact, output)
        return True
    except OSError:
        return False


def store(project: Optional[ProjectBuild], digest: str, output_path: str) -> None:
    """Publish a checksum-validated generation and then its state pointer."""

    if project is None or not project.incremental:
        return
    project.cache_dir.mkdir(parents=True, exist_ok=True)
    artifact = project.artifact_path_for(digest)
    suffix = f".{os.getpid()}.tmp"
    artifact_tmp = Path(str(artifact) + suffix)
    state_tmp = Path(str(project.state_path) + suffix)
    old_digest = ""
    try:
        old_digest = project.state_path.read_text(encoding="ascii").splitlines()[0].strip()
    except (OSError, IndexError, UnicodeError):
        pass
    shutil.copyfile(output_path, artifact_tmp)
    shutil.copymode(output_path, artifact_tmp)
    artifact_digest = _sha256_file(artifact_tmp)
    state_tmp.write_text(digest + "\n" + artifact_digest + "\n", encoding="ascii")
    os.replace(artifact_tmp, artifact)
    os.replace(state_tmp, project.state_path)
    if old_digest and old_digest != digest and re.fullmatch(r"[0-9A-F]{64}", old_digest):
        try:
            project.artifact_path_for(old_digest).unlink()
        except FileNotFoundError:
            pass
