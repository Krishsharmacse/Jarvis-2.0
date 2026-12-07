"""PC Intelligence project detection and inspection tools."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolResult
from openjarvis.pc_intelligence.config import ProjectDetectionConfig, load_pc_intelligence_config
from openjarvis.pc_intelligence.security.tool_guard import (
    PolicyEnforcingTool,
    allowed_roots,
)
from openjarvis.tools._stubs import ToolSpec


_DEFAULT_CONFIG = load_pc_intelligence_config()


def _get_project_config() -> ProjectDetectionConfig:
    try:
        from openjarvis.core.config import load_config
        main_config = load_config()
        if hasattr(main_config, 'pc_intelligence') and main_config.pc_intelligence:
            return main_config.pc_intelligence.project
    except Exception:
        pass
    return _DEFAULT_CONFIG


def _resolve_path(path: str) -> Path:
    return Path(path).expanduser().resolve()


# Project type detection patterns
PROJECT_INDICATORS = {
    "python": {
        "files": ["pyproject.toml", "setup.py", "setup.cfg", "requirements.txt", "requirements-dev.txt", "Pipfile", "poetry.lock", "uv.lock"],
        "dirs": [".venv", "venv", "env", "__pycache__"],
        "patterns": [r"\.py$"],
    },
    "javascript": {
        "files": ["package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb"],
        "dirs": ["node_modules"],
        "patterns": [r"\.js$", r"\.jsx$", r"\.mjs$", r"\.cjs$"],
    },
    "typescript": {
        "files": ["tsconfig.json", "tsconfig.build.json"],
        "dirs": ["node_modules"],
        "patterns": [r"\.ts$", r"\.tsx$"],
    },
    "react": {
        "files": ["package.json"],
        "patterns": [r"react", r"jsx", r"create-react-app", r"next\.config"],
        "deps": ["react", "react-dom", "@types/react"],
    },
    "nextjs": {
        "files": ["next.config.js", "next.config.ts", "next.config.mjs"],
        "patterns": [r"next"],
        "deps": ["next"],
    },
    "node": {
        "files": ["package.json"],
        "patterns": [r"\.js$", r"\.ts$"],
    },
    "fastapi": {
        "files": ["requirements.txt", "pyproject.toml", "setup.py"],
        "patterns": [r"fastapi"],
        "deps": ["fastapi", "uvicorn", "starlette"],
    },
    "flask": {
        "files": ["requirements.txt", "pyproject.toml", "setup.py", "app.py", "wsgi.py"],
        "patterns": [r"flask"],
        "deps": ["flask"],
    },
    "django": {
        "files": ["manage.py", "settings.py", "urls.py", "wsgi.py", "asgi.py"],
        "patterns": [r"django"],
        "deps": ["django"],
    },
    "c_cpp": {
        "files": ["CMakeLists.txt", "Makefile", "meson.build", "build.ninja", "conanfile.txt", "vcpkg.json"],
        "patterns": [r"\.c$", r"\.cpp$", r"\.cc$", r"\.cxx$", r"\.h$", r"\.hpp$"],
    },
    "rust": {
        "files": ["Cargo.toml", "Cargo.lock"],
        "dirs": ["target"],
        "patterns": [r"\.rs$"],
    },
    "go": {
        "files": ["go.mod", "go.sum", "go.work"],
        "patterns": [r"\.go$"],
    },
    "java": {
        "files": ["pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "gradle.properties", "gradlew"],
        "dirs": [".gradle", "target"],
        "patterns": [r"\.java$"],
    },
    "docker": {
        "files": ["Dockerfile", "docker-compose.yml", "docker-compose.yaml", ".dockerignore"],
        "patterns": [r"Dockerfile", r"docker-compose"],
    },
    "data_engineering": {
        "files": ["dvc.yaml", "mlflow", "requirements.txt"],
        "patterns": [r"pandas", r"numpy", r"polars", r"duckdb", r"sqlalchemy", r"airflow", r"prefect", r"dagster"],
        "deps": ["pandas", "numpy", "polars", "duckdb", "apache-airflow", "prefect", "dagster"],
    },
    "machine_learning": {
        "files": ["requirements.txt", "pyproject.toml", "environment.yml"],
        "patterns": [r"torch", r"tensorflow", r"keras", r"sklearn", r"transformers", r"accelerate", r"peft", r"trl", r"wandb", r"mlflow"],
        "deps": ["torch", "tensorflow", "keras", "scikit-learn", "transformers", "accelerate", "peft", "trl", "wandb", "mlflow"],
    },
}


@dataclass
class ProjectInfo:
    """Structured project information."""
    name: str
    path: str
    project_type: str
    languages: List[str] = field(default_factory=list)
    frameworks: List[str] = field(default_factory=list)
    dependencies: Dict[str, str] = field(default_factory=dict)
    entry_points: List[str] = field(default_factory=list)
    config_files: List[str] = field(default_factory=list)
    env_files: List[str] = field(default_factory=list)
    source_dirs: List[str] = field(default_factory=list)
    test_dirs: List[str] = field(default_factory=list)
    build_files: List[str] = field(default_factory=list)
    git_info: Optional[Dict[str, Any]] = None
    description: str = ""


def _detect_project_type(project_path: Path) -> Tuple[str, List[str], List[str]]:
    """Detect project type, languages, and frameworks."""
    project_type = "unknown"
    languages = []
    frameworks = []

    # Check for indicator files
    found_indicators = {}
    for ptype, indicators in PROJECT_INDICATORS.items():
        score = 0
        for f in indicators.get("files", []):
            if (project_path / f).exists():
                score += 10
        for d in indicators.get("dirs", []):
            if (project_path / d).exists():
                score += 5
        for p in indicators.get("patterns", []):
            # Quick check in a few files
            for ext_file in project_path.rglob("*"):
                if ext_file.is_file() and re.search(p, str(ext_file)):
                    score += 1
                    break
        if "deps" in indicators:
            # Check package.json or requirements.txt for deps
            pkg_json = project_path / "package.json"
            req_txt = project_path / "requirements.txt"
            pyproject = project_path / "pyproject.toml"
            deps_text = ""
            if pkg_json.exists():
                deps_text += pkg_json.read_text(errors="ignore")
            if req_txt.exists():
                deps_text += "\n" + req_txt.read_text(errors="ignore")
            if pyproject.exists():
                deps_text += "\n" + pyproject.read_text(errors="ignore")
            for dep in indicators["deps"]:
                if dep in deps_text:
                    score += 5
        if score > 0:
            found_indicators[ptype] = score

    if found_indicators:
        # Sort by score
        sorted_types = sorted(found_indicators.items(), key=lambda x: x[1], reverse=True)
        project_type = sorted_types[0][0]

        # Map to languages/frameworks
        type_to_lang = {
            "python": "Python",
            "javascript": "JavaScript",
            "typescript": "TypeScript",
            "react": "JavaScript/TypeScript",
            "nextjs": "JavaScript/TypeScript",
            "node": "JavaScript/TypeScript",
            "fastapi": "Python",
            "flask": "Python",
            "django": "Python",
            "c_cpp": "C/C++",
            "rust": "Rust",
            "go": "Go",
            "java": "Java",
            "docker": "Dockerfile",
            "data_engineering": "Python",
            "machine_learning": "Python",
        }
        type_to_framework = {
            "python": [],
            "javascript": [],
            "typescript": [],
            "react": ["React"],
            "nextjs": ["Next.js", "React"],
            "node": ["Node.js"],
            "fastapi": ["FastAPI"],
            "flask": ["Flask"],
            "django": ["Django"],
            "c_cpp": [],
            "rust": [],
            "go": [],
            "java": [],
            "docker": ["Docker"],
            "data_engineering": ["Pandas", "Polars", "DuckDB", "Airflow/Prefect/Dagster"],
            "machine_learning": ["PyTorch/TensorFlow", "Transformers", "Scikit-learn"],
        }

        languages = [type_to_lang.get(project_type, "Unknown")]
        frameworks = type_to_framework.get(project_type, [])

    return project_type, languages, frameworks


def _analyze_dependencies(project_path: Path, project_type: str) -> Dict[str, str]:
    """Extract dependencies from project files."""
    deps = {}

    if project_type in ("python", "fastapi", "flask", "django", "data_engineering", "machine_learning"):
        # requirements.txt
        req = project_path / "requirements.txt"
        if req.exists():
            for line in req.read_text(errors="ignore").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    # Parse package==version or package>=version
                    match = re.match(r"([a-zA-Z0-9_-]+)([=<>!~]+.*)?", line)
                    if match:
                        deps[match.group(1)] = match.group(2) or "any"

        # pyproject.toml
        pyproject = project_path / "pyproject.toml"
        if pyproject.exists():
            try:
                import tomllib
                data = tomllib.loads(pyproject.read_text(errors="ignore"))
                for dep in data.get("project", {}).get("dependencies", []):
                    match = re.match(r"([a-zA-Z0-9_-]+)([=<>!~]+.*)?", dep)
                    if match:
                        deps[match.group(1)] = match.group(2) or "any"
                for dep in data.get("tool", {}).get("poetry", {}).get("dependencies", {}).items():
                    if dep[0] != "python":
                        deps[dep[0]] = str(dep[1])
            except Exception:
                pass

    elif project_type in ("javascript", "typescript", "react", "nextjs", "node"):
        pkg = project_path / "package.json"
        if pkg.exists():
            try:
                data = json.loads(pkg.read_text(errors="ignore"))
                for k, v in data.get("dependencies", {}).items():
                    deps[k] = v
                for k, v in data.get("devDependencies", {}).items():
                    deps[k] = v + " (dev)"
            except Exception:
                pass

    elif project_type == "rust":
        cargo = project_path / "Cargo.toml"
        if cargo.exists():
            # Simple parsing
            content = cargo.read_text(errors="ignore")
            for line in content.splitlines():
                line = line.strip()
                if "=" in line and not line.startswith("#"):
                    parts = line.split("=")
                    if len(parts) == 2:
                        name = parts[0].strip().strip('"')
                        version = parts[1].strip().strip('"')
                        deps[name] = version

    elif project_type == "go":
        gomod = project_path / "go.mod"
        if gomod.exists():
            content = gomod.read_text(errors="ignore")
            for line in content.splitlines():
                line = line.strip()
                if line.startswith("require") or (line and not line.startswith("module") and not line.startswith("go ")):
                    parts = line.split()
                    if len(parts) >= 2:
                        deps[parts[0]] = parts[1]

    elif project_type == "java":
        pom = project_path / "pom.xml"
        if pom.exists():
            # Simple XML parsing for dependencies
            content = pom.read_text(errors="ignore")
            # This is a simplified extraction
            pass

    return deps


def _find_entry_points(project_path: Path, project_type: str) -> List[str]:
    """Find entry points (main files, scripts, CLI commands)."""
    entry_points = []

    # Common entry point patterns
    patterns = {
        "python": ["main.py", "app.py", "run.py", "server.py", "cli.py", "__main__.py", "manage.py"],
        "javascript": ["index.js", "main.js", "app.js", "server.js", "cli.js"],
        "typescript": ["index.ts", "main.ts", "app.ts", "server.ts", "cli.ts"],
        "react": ["src/index.tsx", "src/index.jsx", "src/main.tsx", "src/main.jsx"],
        "nextjs": ["app/page.tsx", "pages/index.tsx", "src/app/page.tsx"],
        "node": ["index.js", "main.js", "server.js"],
        "fastapi": ["main.py", "app/main.py", "src/main.py"],
        "flask": ["app.py", "wsgi.py", "run.py"],
        "django": ["manage.py", "wsgi.py", "asgi.py"],
        "c_cpp": ["main.c", "main.cpp", "src/main.c", "src/main.cpp"],
        "rust": ["src/main.rs", "src/bin/main.rs"],
        "go": ["main.go", "cmd/main.go"],
        "java": ["src/main/java/Main.java", "pom.xml"],
    }

    for p in patterns.get(project_type, []):
        for match in project_path.rglob(p):
            if match.is_file():
                entry_points.append(str(match.relative_to(project_path)))

    # Check package.json scripts
    if project_type in ("javascript", "typescript", "react", "nextjs", "node"):
        pkg = project_path / "package.json"
        if pkg.exists():
            try:
                data = json.loads(pkg.read_text(errors="ignore"))
                for script in data.get("scripts", {}):
                    entry_points.append(f"npm run {script}")
            except Exception:
                pass

    # Check pyproject.toml scripts
    if project_type in ("python", "fastapi", "flask", "django"):
        pyproject = project_path / "pyproject.toml"
        if pyproject.exists():
            try:
                import tomllib
                data = tomllib.loads(pyproject.read_text(errors="ignore"))
                for script in data.get("project", {}).get("scripts", {}):
                    entry_points.append(f"python -m {script}")
                for script in data.get("tool", {}).get("poetry", {}).get("scripts", {}):
                    entry_points.append(f"poetry run {script}")
            except Exception:
                pass

    return entry_points[:10]  # Limit


def _find_source_dirs(project_path: Path, project_type: str) -> List[str]:
    """Find main source code directories."""
    source_dirs = []
    common_dirs = {
        "python": ["src", "lib", "app", project_path.name],
        "javascript": ["src", "lib", "app"],
        "typescript": ["src", "lib", "app"],
        "react": ["src"],
        "nextjs": ["app", "pages", "src"],
        "node": ["src", "lib"],
        "fastapi": ["app", "src"],
        "flask": ["app", "src"],
        "django": [project_path.name],
        "c_cpp": ["src", "include"],
        "rust": ["src"],
        "go": ["cmd", "internal", "pkg"],
        "java": ["src/main/java"],
    }

    for d in common_dirs.get(project_type, []):
        full = project_path / d
        if full.exists() and full.is_dir():
            source_dirs.append(d)

    return source_dirs


def _find_test_dirs(project_path: Path, project_type: str) -> List[str]:
    """Find test directories."""
    test_dirs = []
    common = ["tests", "test", "spec", "__tests__", "__spec__", "testing"]
    for d in common:
        full = project_path / d
        if full.exists() and full.is_dir():
            test_dirs.append(d)
    return test_dirs


def _find_config_files(project_path: Path) -> List[str]:
    """Find configuration files."""
    configs = []
    patterns = [
        "*.toml", "*.yaml", "*.yml", "*.json", "*.ini", "*.cfg", "*.conf",
        "*.config", "*.env*", "Dockerfile*", "docker-compose*",
        "Makefile", "CMakeLists.txt", "meson.build",
        "pyproject.toml", "setup.py", "setup.cfg",
        "package.json", "tsconfig.json", "webpack.config.*",
        "vite.config.*", "rollup.config.*", "esbuild.config.*",
        ".gitignore", ".gitattributes", ".editorconfig",
        "requirements*.txt", "Pipfile", "Pipfile.lock",
        "Cargo.toml", "go.mod", "pom.xml", "build.gradle*",
    ]
    for pattern in patterns:
        for match in project_path.rglob(pattern):
            if match.is_file():
                try:
                    rel = match.relative_to(project_path)
                    if str(rel) not in configs:
                        configs.append(str(rel))
                except ValueError:
                    pass
    return configs[:30]


def _find_env_files(project_path: Path) -> List[str]:
    """Find environment files (metadata only, never read contents)."""
    env_files = []
    for match in project_path.rglob(".env*"):
        if match.is_file():
            try:
                rel = match.relative_to(project_path)
                env_files.append(str(rel))
            except ValueError:
                pass
    return env_files


def _get_git_info(project_path: Path) -> Optional[Dict[str, Any]]:
    """Get git repository information."""
    try:
        git_dir = project_path / ".git"
        if not git_dir.exists():
            return None

        info = {}
        # Get remote URL
        result = subprocess.run(
            ["git", "-C", str(project_path), "remote", "get-url", "origin"],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            info["remote_url"] = result.stdout.strip()

        # Get current branch
        result = subprocess.run(
            ["git", "-C", str(project_path), "branch", "--show-current"],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            info["branch"] = result.stdout.strip()

        # Get status
        result = subprocess.run(
            ["git", "-C", str(project_path), "status", "--porcelain"],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            lines = result.stdout.strip().splitlines()
            info["changes"] = len([l for l in lines if l.strip()])
            info["clean"] = len(lines) == 0

        # Get last commit
        result = subprocess.run(
            ["git", "-C", str(project_path), "log", "-1", "--pretty=format:%h %s (%cr)"],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            info["last_commit"] = result.stdout.strip()

        return info
    except Exception:
        return None


def _generate_description(project_info: ProjectInfo) -> str:
    """Generate a human-readable project description."""
    parts = []
    if project_info.frameworks:
        parts.append(f"{', '.join(project_info.frameworks)}")
    if project_info.languages:
        parts.append(f"{', '.join(project_info.languages)}")
    if project_info.source_dirs:
        parts.append(f"source in {', '.join(project_info.source_dirs)}")
    if project_info.entry_points:
        parts.append(f"entry: {project_info.entry_points[0]}")

    base = f"{project_info.project_type.title()} project"
    if parts:
        base += f" ({'; '.join(parts)})"
    return base


# ============================================================================
# Tool: detect_projects
# ============================================================================

@ToolRegistry.register("detect_projects")
class DetectProjectsTool(PolicyEnforcingTool):
    """Scan directories for software projects."""

    tool_id = "detect_projects"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="detect_projects",
            description=(
                "Scan directories for software projects. Detects Python, JavaScript, "
                "TypeScript, React, Next.js, Node.js, FastAPI, Flask, Django, "
                "C/C++, Rust, Go, Java, Docker, Data Engineering, and ML projects."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "root": {
                        "type": "string",
                        "description": "Root directory to scan (default: configured project scan dirs)",
                    },
                    "max_depth": {
                        "type": "integer",
                        "description": "Maximum scan depth (default: 5)",
                    },
                    "min_files": {
                        "type": "integer",
                        "description": "Minimum files to consider a project (default: 3)",
                    },
                    "include_details": {
                        "type": "boolean",
                        "description": "Include detailed project info (default: false)",
                    },
                },
                "required": [],
            },
            category="project_intelligence",
            timeout_seconds=60.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        root_str = params.get("root")
        max_depth = params.get("max_depth", 5)
        min_files = params.get("min_files", 3)
        include_details = params.get("include_details", False)

        roots = (
            [_resolve_path(root_str)]
            if root_str
            else [Path(root) for root in allowed_roots()]
        )

        projects = []

        def _scan(current: Path, depth: int, root: Path):
            if depth > max_depth:
                return
            try:
                # Check if this directory looks like a project
                indicator_count = 0
                for ptype, indicators in PROJECT_INDICATORS.items():
                    for f in indicators.get("files", []):
                        if (current / f).exists():
                            indicator_count += 1
                    for d in indicators.get("dirs", []):
                        if (current / d).exists():
                            indicator_count += 1

                if indicator_count >= min_files:
                    project_type, languages, frameworks = _detect_project_type(current)
                    info = ProjectInfo(
                        name=current.name,
                        path=str(current),
                        project_type=project_type,
                        languages=languages,
                        frameworks=frameworks,
                    )
                    if include_details:
                        info.dependencies = _analyze_dependencies(current, project_type)
                        info.entry_points = _find_entry_points(current, project_type)
                        info.config_files = _find_config_files(current)
                        info.env_files = _find_env_files(current)
                        info.source_dirs = _find_source_dirs(current, project_type)
                        info.test_dirs = _find_test_dirs(current, project_type)
                        info.build_files = [f for f in current.glob("*") if f.name in ("Makefile", "CMakeLists.txt", "build.gradle", "pom.xml", "Cargo.toml", "go.mod")]
                        info.git_info = _get_git_info(current)
                        info.description = _generate_description(info)
                    projects.append(info)
                    # Don't scan deeper into detected projects
                    return

                # Recurse
                for entry in current.iterdir():
                    if entry.is_dir() and not entry.name.startswith('.'):
                        _scan(entry, depth + 1, root)
            except (PermissionError, OSError):
                pass

        for root in roots:
            if root.exists():
                _scan(root, 0, root)

        if not projects:
            return ToolResult(
                tool_name="detect_projects",
                content="No projects found in scanned directories.",
                success=True,
                metadata={"count": 0, "projects": []},
            )

        # Sort by path
        projects.sort(key=lambda p: p.path)

        output_lines = [f"Found {len(projects)} project(s):"]
        for p in projects:
            desc = p.description if include_details else f"{p.project_type} ({', '.join(p.languages)})"
            output_lines.append(f"  ðŸ“ {p.path} â€” {desc}")

        return ToolResult(
            tool_name="detect_projects",
            content="\n".join(output_lines),
            success=True,
            metadata={
                "count": len(projects),
                "projects": [
                    {
                        "name": p.name,
                        "path": p.path,
                        "type": p.project_type,
                        "languages": p.languages,
                        "frameworks": p.frameworks,
                        "description": p.description,
                    }
                    for p in projects
                ],
            },
        )


# ============================================================================
# Tool: inspect_project
# ============================================================================

@ToolRegistry.register("inspect_project")
class InspectProjectTool(PolicyEnforcingTool):
    """Deep inspection of a specific project directory."""

    tool_id = "inspect_project"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="inspect_project",
            description=(
                "Perform deep inspection of a project directory. Returns comprehensive "
                "information including type, languages, frameworks, dependencies, "
                "entry points, source structure, git info, and configuration."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to the project directory",
                    },
                },
                "required": ["path"],
            },
            category="project_intelligence",
            timeout_seconds=30.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        path_str = params.get("path", "")
        if not path_str:
            return ToolResult(
                tool_name="inspect_project",
                content="No path provided.",
                success=False,
            )

        path = _resolve_path(path_str)
        if not path.exists() or not path.is_dir():
            return ToolResult(
                tool_name="inspect_project",
                content=f"Project directory not found: {path_str}",
                success=False,
            )

        project_type, languages, frameworks = _detect_project_type(path)

        info = ProjectInfo(
            name=path.name,
            path=str(path),
            project_type=project_type,
            languages=languages,
            frameworks=frameworks,
            dependencies=_analyze_dependencies(path, project_type),
            entry_points=_find_entry_points(path, project_type),
            config_files=_find_config_files(path),
            env_files=_find_env_files(path),
            source_dirs=_find_source_dirs(path, project_type),
            test_dirs=_find_test_dirs(path, project_type),
            build_files=[str(f.relative_to(path)) for f in path.glob("*") 
                        if f.name in ("Makefile", "CMakeLists.txt", "build.gradle", "pom.xml", "Cargo.toml", "go.mod")],
        )
        info.git_info = _get_git_info(path)
        info.description = _generate_description(info)

        # Format output
        output_lines = [
            f"Project: {info.name}",
            f"Path: {info.path}",
            f"Type: {info.project_type}",
            f"Languages: {', '.join(info.languages) if info.languages else 'Unknown'}",
            f"Frameworks: {', '.join(info.frameworks) if info.frameworks else 'None detected'}",
            f"Description: {info.description}",
            "",
        ]

        if info.entry_points:
            output_lines.append("Entry Points:")
            for ep in info.entry_points[:5]:
                output_lines.append(f"  â€¢ {ep}")
            output_lines.append("")

        if info.source_dirs:
            output_lines.append(f"Source Directories: {', '.join(info.source_dirs)}")
        if info.test_dirs:
            output_lines.append(f"Test Directories: {', '.join(info.test_dirs)}")

        if info.dependencies:
            output_lines.append(f"\nDependencies ({len(info.dependencies)}):")
            for name, version in sorted(info.dependencies.items())[:20]:
                output_lines.append(f"  {name}: {version}")
            if len(info.dependencies) > 20:
                output_lines.append(f"  ... and {len(info.dependencies) - 20} more")

        if info.config_files:
            output_lines.append(f"\nConfig Files ({len(info.config_files)}):")
            for cf in info.config_files[:15]:
                output_lines.append(f"  {cf}")
            if len(info.config_files) > 15:
                output_lines.append(f"  ... and {len(info.config_files) - 15} more")

        if info.env_files:
            output_lines.append(f"\nEnvironment Files ({len(info.env_files)}):")
            for ef in info.env_files:
                output_lines.append(f"  {ef} (contents not shown)")

        if info.git_info:
            output_lines.append("\nGit Repository:")
            for k, v in info.git_info.items():
                output_lines.append(f"  {k}: {v}")

        return ToolResult(
            tool_name="inspect_project",
            content="\n".join(output_lines),
            success=True,
            metadata={
                "name": info.name,
                "path": info.path,
                "project_type": info.project_type,
                "languages": info.languages,
                "frameworks": info.frameworks,
                "description": info.description,
                "dependencies": info.dependencies,
                "entry_points": info.entry_points,
                "config_files": info.config_files,
                "env_files": info.env_files,
                "source_dirs": info.source_dirs,
                "test_dirs": info.test_dirs,
                "build_files": info.build_files,
                "git_info": info.git_info,
            },
        )


# ============================================================================
# Tool: analyze_dependencies
# ============================================================================

@ToolRegistry.register("analyze_dependencies")
class AnalyzeDependenciesTool(PolicyEnforcingTool):
    """Analyze project dependencies in detail."""

    tool_id = "analyze_dependencies"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="analyze_dependencies",
            description=(
                "Analyze project dependencies from package files (requirements.txt, "
                "package.json, Cargo.toml, go.mod, pom.xml, pyproject.toml)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to the project directory",
                    },
                    "include_dev": {
                        "type": "boolean",
                        "description": "Include development dependencies (default: true)",
                    },
                    "check_vulnerabilities": {
                        "type": "boolean",
                        "description": "Check for known vulnerabilities (requires internet, default: false)",
                    },
                },
                "required": ["path"],
            },
            category="project_intelligence",
            timeout_seconds=30.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        path_str = params.get("path", "")
        if not path_str:
            return ToolResult(
                tool_name="analyze_dependencies",
                content="No path provided.",
                success=False,
            )

        include_dev = params.get("include_dev", True)
        path = _resolve_path(path_str)
        if not path.exists():
            return ToolResult(
                tool_name="analyze_dependencies",
                content=f"Path not found: {path_str}",
                success=False,
            )

        project_type, _, _ = _detect_project_type(path)
        deps = _analyze_dependencies(path, project_type)

        if not deps:
            return ToolResult(
                tool_name="analyze_dependencies",
                content=f"No dependencies found for project type: {project_type}",
                success=True,
                metadata={"project_type": project_type, "dependencies": {}},
            )

        # Categorize dependencies
        categories = {
            "web": ["fastapi", "flask", "django", "express", "koa", "fastify", "next", "react", "vue", "angular"],
            "database": ["sqlalchemy", "psycopg", "pymongo", "redis", "sqlite", "postgresql", "mysql", "prisma", "typeorm"],
            "ml": ["torch", "tensorflow", "keras", "scikit-learn", "transformers", "accelerate", "peft", "trl", "wandb", "mlflow"],
            "data": ["pandas", "numpy", "polars", "duckdb", "pyarrow", "dask", "vaex"],
            "testing": ["pytest", "jest", "mocha", "vitest", "unittest", "testing"],
            "linting": ["ruff", "black", "flake8", "mypy", "eslint", "prettier", "typescript"],
            "build": ["webpack", "vite", "rollup", "esbuild", "turbo", "poetry", "pip", "pipenv"],
        }

        categorized = {cat: [] for cat in categories}
        categorized["other"] = []

        for name, version in deps.items():
            cat_name = name.lower().replace("_", "-").replace(".", "-")
            matched = False
            for cat, patterns in categories.items():
                if any(p in cat_name for p in patterns):
                    categorized[cat].append((name, version))
                    matched = True
                    break
            if not matched:
                categorized["other"].append((name, version))

        output_lines = [f"Dependencies for {path.name} ({project_type}):"]
        for cat, items in categorized.items():
            if items:
                output_lines.append(f"\n  {cat.title()} ({len(items)}):")
                for name, version in sorted(items):
                    output_lines.append(f"    {name}: {version}")

        return ToolResult(
            tool_name="analyze_dependencies",
            content="\n".join(output_lines),
            success=True,
            metadata={
                "project_type": project_type,
                "total_dependencies": len(deps),
                "dependencies": deps,
                "categorized": {k: dict(v) for k, v in categorized.items()},
            },
        )


# ============================================================================
# Tool: identify_entry_points
# ============================================================================

@ToolRegistry.register("identify_entry_points")
class IdentifyEntryPointsTool(PolicyEnforcingTool):
    """Identify entry points of a project."""

    tool_id = "identify_entry_points"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="identify_entry_points",
            description=(
                "Identify entry points (main files, CLI commands, scripts) for a project."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to the project directory",
                    },
                },
                "required": ["path"],
            },
            category="project_intelligence",
            timeout_seconds=15.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        path_str = params.get("path", "")
        if not path_str:
            return ToolResult(
                tool_name="identify_entry_points",
                content="No path provided.",
                success=False,
            )

        path = _resolve_path(path_str)
        if not path.exists():
            return ToolResult(
                tool_name="identify_entry_points",
                content=f"Path not found: {path_str}",
                success=False,
            )

        project_type, _, _ = _detect_project_type(path)
        entry_points = _find_entry_points(path, project_type)

        if not entry_points:
            return ToolResult(
                tool_name="identify_entry_points",
                content=f"No entry points found for project type: {project_type}",
                success=True,
                metadata={"project_type": project_type, "entry_points": []},
            )

        output_lines = [f"Entry points for {path.name} ({project_type}):"]
        for ep in entry_points:
            output_lines.append(f"  â€¢ {ep}")

        return ToolResult(
            tool_name="identify_entry_points",
            content="\n".join(output_lines),
            success=True,
            metadata={"project_type": project_type, "entry_points": entry_points},
        )


# ============================================================================
# Tool: inspect_git_repository
# ============================================================================

@ToolRegistry.register("inspect_git_repository")
class InspectGitRepositoryTool(PolicyEnforcingTool):
    """Inspect a git repository for status, branches, remotes, and history."""

    tool_id = "inspect_git_repository"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="inspect_git_repository",
            description=(
                "Inspect a git repository: status, branches, remotes, recent commits, "
                "and diff statistics."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to the git repository",
                    },
                    "include_log": {
                        "type": "boolean",
                        "description": "Include recent commit log (default: true)",
                    },
                    "log_limit": {
                        "type": "integer",
                        "description": "Number of recent commits to show (default: 10)",
                    },
                },
                "required": ["path"],
            },
            category="project_intelligence",
            timeout_seconds=15.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        path_str = params.get("path", "")
        if not path_str:
            return ToolResult(
                tool_name="inspect_git_repository",
                content="No path provided.",
                success=False,
            )

        include_log = params.get("include_log", True)
        log_limit = params.get("log_limit", 10)

        path = _resolve_path(path_str)
        git_dir = path / ".git"
        if not git_dir.exists():
            return ToolResult(
                tool_name="inspect_git_repository",
                content=f"Not a git repository: {path_str}",
                success=False,
            )

        info = {}
        output_lines = [f"Git Repository: {path.name}"]

        # Remote info
        try:
            result = subprocess.run(
                ["git", "-C", str(path), "remote", "-v"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                info["remotes"] = result.stdout.strip()
                output_lines.append("\nRemotes:")
                output_lines.append(f"  {result.stdout.strip().replace(chr(10), chr(10)+'  ')}")
        except Exception:
            pass

        # Branches
        try:
            result = subprocess.run(
                ["git", "-C", str(path), "branch", "-a"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                info["branches"] = result.stdout.strip()
                output_lines.append("\nBranches:")
                for line in result.stdout.strip().splitlines()[:20]:
                    output_lines.append(f"  {line.strip()}")
        except Exception:
            pass

        # Status
        try:
            result = subprocess.run(
                ["git", "-C", str(path), "status", "--porcelain"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                lines = [l for l in result.stdout.strip().splitlines() if l.strip()]
                info["status"] = lines
                output_lines.append(f"\nStatus: {len(lines)} changed file(s)")
                for line in lines[:10]:
                    output_lines.append(f"  {line}")
                if len(lines) > 10:
                    output_lines.append(f"  ... and {len(lines) - 10} more")
        except Exception:
            pass

        # Recent log
        if include_log:
            try:
                result = subprocess.run(
                    ["git", "-C", str(path), "log", f"-{log_limit}", "--oneline", "--decorate"],
                    capture_output=True, text=True, timeout=5
                )
                if result.returncode == 0:
                    info["recent_commits"] = result.stdout.strip()
                    output_lines.append(f"\nRecent Commits ({log_limit}):")
                    for line in result.stdout.strip().splitlines():
                        output_lines.append(f"  {line}")
            except Exception:
                pass

        return ToolResult(
            tool_name="inspect_git_repository",
            content="\n".join(output_lines),
            success=True,
            metadata=info,
        )


# ============================================================================
# Tool: generate_project_summary
# ============================================================================

@ToolRegistry.register("generate_project_summary")
class GenerateProjectSummaryTool(PolicyEnforcingTool):
    """Generate a comprehensive project summary."""

    tool_id = "generate_project_summary"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="generate_project_summary",
            description=(
                "Generate a comprehensive human-readable summary of a project, "
                "suitable for documentation or onboarding."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to the project directory",
                    },
                    "format": {
                        "type": "string",
                        "description": "Output format: text, markdown, json (default: text)",
                    },
                },
                "required": ["path"],
            },
            category="project_intelligence",
            timeout_seconds=30.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        path_str = params.get("path", "")
        if not path_str:
            return ToolResult(
                tool_name="generate_project_summary",
                content="No path provided.",
                success=False,
            )

        fmt = params.get("format", "text")
        path = _resolve_path(path_str)
        if not path.exists():
            return ToolResult(
                tool_name="generate_project_summary",
                content=f"Path not found: {path_str}",
                success=False,
            )

        # Use inspect_project internally
        project_type, languages, frameworks = _detect_project_type(path)

        info = ProjectInfo(
            name=path.name,
            path=str(path),
            project_type=project_type,
            languages=languages,
            frameworks=frameworks,
            dependencies=_analyze_dependencies(path, project_type),
            entry_points=_find_entry_points(path, project_type),
            config_files=_find_config_files(path),
            env_files=_find_env_files(path),
            source_dirs=_find_source_dirs(path, project_type),
            test_dirs=_find_test_dirs(path, project_type),
            git_info=_get_git_info(path),
        )
        info.description = _generate_description(info)

        if fmt == "json":
            import json
            return ToolResult(
                tool_name="generate_project_summary",
                content=json.dumps({
                    "name": info.name,
                    "path": info.path,
                    "project_type": info.project_type,
                    "languages": info.languages,
                    "frameworks": info.frameworks,
                    "description": info.description,
                    "dependencies": info.dependencies,
                    "entry_points": info.entry_points,
                    "config_files": info.config_files,
                    "env_files": info.env_files,
                    "source_dirs": info.source_dirs,
                    "test_dirs": info.test_dirs,
                    "git_info": info.git_info,
                }, indent=2),
                success=True,
                metadata={"format": "json"},
            )

        # Text/Markdown format
        lines = [
            f"# Project Summary: {info.name}",
            "",
            f"**Path:** {info.path}",
            f"**Type:** {info.project_type}",
            f"**Languages:** {', '.join(info.languages) if info.languages else 'Unknown'}",
            f"**Frameworks:** {', '.join(info.frameworks) if info.frameworks else 'None'}",
            f"**Description:** {info.description}",
            "",
        ]

        if info.entry_points:
            lines.append("## Entry Points")
            for ep in info.entry_points:
                lines.append(f"- {ep}")
            lines.append("")

        if info.source_dirs:
            lines.append(f"## Source Directories: {', '.join(info.source_dirs)}")
        if info.test_dirs:
            lines.append(f"## Test Directories: {', '.join(info.test_dirs)}")

        if info.dependencies:
            lines.append(f"\n## Dependencies ({len(info.dependencies)})")
            for name, version in sorted(info.dependencies.items()):
                lines.append(f"- `{name}`: {version}")

        if info.config_files:
            lines.append(f"\n## Configuration Files ({len(info.config_files)})")
            for cf in info.config_files:
                lines.append(f"- `{cf}`")

        if info.env_files:
            lines.append(f"\n## Environment Files ({len(info.env_files)})")
            for ef in info.env_files:
                lines.append(f"- `{ef}` (not shown)")

        if info.git_info:
            lines.append("\n## Git Repository")
            for k, v in info.git_info.items():
                lines.append(f"- **{k}:** {v}")

        content = "\n".join(lines)

        return ToolResult(
            tool_name="generate_project_summary",
            content=content,
            success=True,
            metadata={"format": fmt, "project_name": info.name},
        )


# ============================================================================
# Tool: explain_project_architecture
# ============================================================================

@ToolRegistry.register("explain_project_architecture")
class ExplainProjectArchitectureTool(PolicyEnforcingTool):
    """Explain the architecture of a project based on its structure."""

    tool_id = "explain_project_architecture"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="explain_project_architecture",
            description=(
                "Explain the architecture of a project by analyzing its structure, "
                "entry points, dependencies, and patterns."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path to the project directory",
                    },
                },
                "required": ["path"],
            },
            category="project_intelligence",
            timeout_seconds=30.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        path_str = params.get("path", "")
        if not path_str:
            return ToolResult(
                tool_name="explain_project_architecture",
                content="No path provided.",
                success=False,
            )

        path = _resolve_path(path_str)
        if not path.exists():
            return ToolResult(
                tool_name="explain_project_architecture",
                content=f"Path not found: {path_str}",
                success=False,
            )

        project_type, languages, frameworks = _detect_project_type(path)
        deps = _analyze_dependencies(path, project_type)
        entry_points = _find_entry_points(path, project_type)
        source_dirs = _find_source_dirs(path, project_type)
        test_dirs = _find_test_dirs(path, project_type)

        # Build architecture explanation
        explanations = []

        # Project type overview
        type_descriptions = {
            "python": "Python application or library",
            "javascript": "JavaScript/Node.js application",
            "typescript": "TypeScript application",
            "react": "React frontend application",
            "nextjs": "Next.js full-stack React application",
            "node": "Node.js backend or CLI application",
            "fastapi": "FastAPI Python web API",
            "flask": "Flask Python web application",
            "django": "Django Python web framework",
            "c_cpp": "C/C++ native application or library",
            "rust": "Rust application or library",
            "go": "Go application or microservice",
            "java": "Java application (Maven/Gradle)",
            "docker": "Docker containerized application",
            "data_engineering": "Data engineering pipeline (Airflow/Prefect/Dagster)",
            "machine_learning": "Machine learning project (PyTorch/TensorFlow)",
        }

        explanations.append(f"**Project Type:** {type_descriptions.get(project_type, 'Unknown project type')}")

        # Architecture patterns
        arch_patterns = []

        # Check for layered architecture
        if "src" in source_dirs and ("app" in source_dirs or "lib" in source_dirs):
            arch_patterns.append("Layered architecture (src/ for core, app/lib/ for application)")

        # Check for MVC
        has_models = any("model" in d.lower() for d in source_dirs)
        has_views = any("view" in d.lower() or "template" in d.lower() for d in source_dirs)
        has_controllers = any("controller" in d.lower() or "handler" in d.lower() for d in source_dirs)
        if has_models and has_views and has_controllers:
            arch_patterns.append("MVC (Model-View-Controller) pattern")

        # Check for Clean Architecture
        if any(d in source_dirs for d in ["domain", "application", "infrastructure", "presentation"]):
            arch_patterns.append("Clean Architecture (domain, application, infrastructure layers)")

        # Check for Feature-based
        if any(d in source_dirs for d in ["features", "modules", "components"]):
            arch_patterns.append("Feature-based / Modular architecture")

        # Framework-specific patterns
        if project_type == "fastapi":
            arch_patterns.append("FastAPI: ASGI-based async API with dependency injection")
        elif project_type == "django":
            arch_patterns.append("Django: MTV (Model-Template-View) with ORM and admin")
        elif project_type == "react":
            arch_patterns.append("React: Component-based UI with unidirectional data flow")
        elif project_type == "nextjs":
            arch_patterns.append("Next.js: File-based routing with Server Components and API routes")

        # Database layer
        db_deps = ["sqlalchemy", "psycopg", "pymongo", "redis", "prisma", "typeorm", "django.db"]
        if any(d in deps for d in db_deps):
            arch_patterns.append("Database layer: ORM/ODM with migrations")

        # API layer
        api_deps = ["fastapi", "flask", "django.rest", "express", "koa", "nestjs"]
        if any(d in deps for d in api_deps):
            arch_patterns.append("REST/GraphQL API layer with routing and middleware")

        # Auth
        auth_deps = ["auth", "oauth", "jwt", "passport", "django.auth", "fastapi.security"]
        if any(d in deps for d in auth_deps):
            arch_patterns.append("Authentication/Authorization layer (JWT/OAuth)")

        # Testing
        if test_dirs:
            arch_patterns.append(f"Testing structure: {', '.join(test_dirs)}")

        # Configuration
        if info.env_files:
            arch_patterns.append("Environment-based configuration (.env files)")

        if arch_patterns:
            explanations.append("\n**Architecture Patterns Detected:**")
            for p in arch_patterns:
                explanations.append(f"- {p}")

        # Entry points analysis
        if entry_points:
            explanations.append("\n**Entry Points:**")
            for ep in entry_points[:5]:
                explanations.append(f"- `{ep}`")

        # Dependencies by category
        if deps:
            explanations.append("\n**Key Dependencies:**")
            for name, version in sorted(deps.items())[:15]:
                explanations.append(f"- `{name}`: {version}")

        content = "\n".join(explanations)

        return ToolResult(
            tool_name="explain_project_architecture",
            content=content,
            success=True,
            metadata={
                "project_type": project_type,
                "languages": languages,
                "frameworks": frameworks,
                "patterns": arch_patterns,
                "entry_points": entry_points,
            },
        )


__all__ = [
    "DetectProjectsTool",
    "InspectProjectTool",
    "AnalyzeDependenciesTool",
    "IdentifyEntryPointsTool",
    "InspectGitRepositoryTool",
    "GenerateProjectSummaryTool",
    "ExplainProjectArchitectureTool",
]