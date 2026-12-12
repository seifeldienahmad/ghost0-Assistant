from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import urllib.request
from enum import StrEnum
from pathlib import Path
from typing import Any

from dotenv import dotenv_values


class GatewayStartupError(RuntimeError):
    pass


class GatewayState(StrEnum):
    STOPPED = "stopped"
    STARTING = "starting"
    READY = "ready"
    STOPPING = "stopping"
    FAILED = "failed"


class GatewayManager:
    EXPECTED_COMMIT = "6dcf4b6c349050a0255e7225d428b12e0e2a6a69"
    MINIMUM_NODE_VERSION = (22, 19, 0)
    MINIMUM_NPM_VERSION = (12, 2, 2)
    _PROCESS_ENV_ALLOWLIST = (
        "PATH",
        "HOME",
        "USERPROFILE",
        "TMP",
        "TEMP",
        "TMPDIR",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "APPDATA",
        "LOCALAPPDATA",
    )

    def __init__(
        self,
        project_root: Path,
        port: int = 7373,
        readiness_timeout: float = 30.0,
    ) -> None:
        self.project_root = project_root
        self.integration = project_root / "integrations" / "app-free-llm-gateway"
        self.data_dir = project_root / "integrations" / "data"
        self.key_file = self.data_dir / ".gateway-keys.json"
        self.port = port
        self.readiness_timeout = readiness_timeout
        self._process: subprocess.Popen[Any] | None = None
        self._diagnostic_file: Any | None = None
        self._state = GatewayState.STOPPED
        self._runtime_master_key = f"fgk-master-{secrets.token_hex(16)}"
        self._runtime_encryption_key = secrets.token_hex(32)

    @property
    def state(self) -> GatewayState:
        return self._state

    def start(self) -> str:
        if not self._valid_master_key(self._runtime_master_key):
            self._runtime_master_key = f"fgk-master-{secrets.token_hex(16)}"
            self._runtime_encryption_key = secrets.token_hex(32)
        if self._state is GatewayState.READY:
            if self._process is not None and self._process.poll() is None:
                key = self._discover_and_verify_key()
                if key:
                    return key
            self._state = GatewayState.FAILED
            self.stop()
            raise GatewayStartupError(
                "The previously started Gateway is no longer usable."
            )
        if self._state is GatewayState.STARTING:
            raise GatewayStartupError("Gateway startup is already in progress.")

        self._state = GatewayState.STARTING
        try:
            self._validate_version()
            node = shutil.which("node")
            npm = shutil.which("npm")
            if not node or not npm:
                raise GatewayStartupError(
                    "Local gateway requires Node.js >=22.19.0 and npm >=12.2.2."
                )
            self._validate_node_versions(node, npm)
            if self.data_dir.is_symlink():
                raise GatewayStartupError(
                    "Gateway data directory must not be a symlink."
                )
            self.data_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self.data_dir, 0o700)

            if self._health_ready():
                raise GatewayStartupError(
                    "The configured Gateway port is already occupied by an "
                    "unrelated or existing listener."
                )
            if not self._port_available():
                raise GatewayStartupError(
                    "The configured Gateway port is already occupied."
                )

            env = self._gateway_environment()
            self._install_and_build(npm, env)
            try:
                self._diagnostic_file = tempfile.TemporaryFile(mode="w+b")
                self._process = subprocess.Popen(
                    [npm, "run", "start:gateway", "--silent"],
                    cwd=self.integration,
                    env=env,
                    stdout=self._diagnostic_file,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
            except OSError as error:
                self._close_diagnostics()
                raise GatewayStartupError(
                    "Could not start the local gateway process."
                ) from error

            if not self._wait_ready():
                diagnostics = self._diagnostic_tail()
                raise GatewayStartupError(
                    "Local gateway did not become ready within the startup timeout."
                    + diagnostics
                )
            if self._process.poll() is not None:
                diagnostics = self._diagnostic_tail()
                raise GatewayStartupError(
                    "Local gateway process exited during startup." + diagnostics
                )

            key = self._discover_and_verify_key()
            if not key:
                diagnostics = self._diagnostic_tail()
                raise GatewayStartupError(
                    "Gateway started but did not persist a valid usable MASTER_KEY."
                    + diagnostics
                )
            self._state = GatewayState.READY
            os.environ["GHOST0_LLM_GATEWAY_API_KEY"] = key
            return key
        except GatewayStartupError:
            self._state = GatewayState.FAILED
            self.stop()
            self._state = GatewayState.FAILED
            raise
        except Exception as error:
            diagnostics = self._diagnostic_tail() if self._process is not None else ""
            self.stop()
            self._state = GatewayState.FAILED
            raise GatewayStartupError(
                "Unexpected failure while starting the local gateway." + diagnostics
            ) from error

    def stop(self) -> None:
        self._state = GatewayState.STOPPING
        process = self._process
        if process is None:
            self._close_diagnostics()
            self._clear_runtime_credentials()
            self._state = GatewayState.STOPPED
            return
        if process.poll() is None:
            try:
                if os.name == "posix":
                    os.killpg(process.pid, signal.SIGTERM)
                else:
                    process.terminate()
            except (ProcessLookupError, OSError):
                pass
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                try:
                    if os.name == "posix":
                        os.killpg(process.pid, signal.SIGKILL)
                    else:
                        process.kill()
                except (ProcessLookupError, OSError):
                    pass
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
        else:
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
        self._process = None
        self._close_diagnostics()
        self._clear_runtime_credentials()
        self._state = GatewayState.STOPPED

    def close(self) -> None:
        self.stop()

    def _clear_runtime_credentials(self) -> None:
        if os.environ.get("GHOST0_LLM_GATEWAY_API_KEY") == self._runtime_master_key:
            os.environ.pop("GHOST0_LLM_GATEWAY_API_KEY", None)
        self._runtime_master_key = ""
        self._runtime_encryption_key = ""

    def _port_available(self) -> bool:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", self.port))
            return True
        except OSError:
            return False
        finally:
            probe.close()

    def _validate_version(self) -> None:
        if not (self.integration / ".git").exists():
            raise GatewayStartupError(
                "The gateway submodule is missing at integrations/app-free-llm-gateway."
            )
        result = subprocess.run(
            ["git", "-C", str(self.integration), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        commit = result.stdout.strip()
        if result.returncode != 0 or commit != self.EXPECTED_COMMIT:
            raise GatewayStartupError(
                "The local gateway submodule version does not match the "
                "approved integration commit."
            )

    @staticmethod
    def _validate_node_versions(node: str, npm: str) -> None:
        node_result = subprocess.run(
            [node, "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
        npm_result = subprocess.run(
            [npm, "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
        node_match = re.fullmatch(
            r"v(\d+)\.(\d+)\.(\d+)(?:[-+].*)?",
            node_result.stdout.strip(),
        )
        npm_match = re.fullmatch(
            r"(\d+)\.(\d+)\.(\d+)(?:[-+].*)?", npm_result.stdout.strip()
        )
        if (
            node_result.returncode != 0
            or npm_result.returncode != 0
            or node_match is None
            or npm_match is None
            or tuple(map(int, node_match.groups()[:3]))
            < GatewayManager.MINIMUM_NODE_VERSION
            or tuple(map(int, npm_match.groups()[:3]))
            < GatewayManager.MINIMUM_NPM_VERSION
        ):
            raise GatewayStartupError(
                "The local gateway requires Node.js >=22.19.0 and npm >=12.2.2 "
                f"(detected Node.js {node_result.stdout.strip() or 'missing'}, "
                f"npm {npm_result.stdout.strip() or 'missing'})."
            )

    def _install_and_build(self, npm: str, env: dict[str, str]) -> None:
        strict_env = dict(env)
        strict_env["npm_config_strict_allow_scripts"] = "true"
        strict_env["npm_config_ignore_scripts"] = "false"
        dependency_fingerprint = self._dependency_fingerprint()
        dep_valid = self._dependencies_valid(dependency_fingerprint)
        if not dep_valid:
            result = subprocess.run(
                [
                    npm,
                    "ci",
                    "--no-audit",
                    "--no-fund",
                    "--strict-allow-scripts=true",
                ],
                cwd=self.integration,
                env=strict_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if result.returncode != 0:
                raise GatewayStartupError(
                    "Could not install the local gateway dependencies."
                )
            if not self._dependencies_valid(
                dependency_fingerprint, verify_marker=False
            ):
                raise GatewayStartupError(
                    "Gateway dependency installation completed without a complete dependency tree."
                )
            self._write_state_marker("dependencies", dependency_fingerprint)
        dist_entry = self.integration / "apps" / "gateway" / "dist" / "index.js"
        build_fingerprint = self._build_fingerprint(dependency_fingerprint)
        build_valid = (
            dist_entry.is_file()
            and self._read_state_marker("build") == build_fingerprint
        )
        if not build_valid:
            result = subprocess.run(
                [npm, "run", "build:gateway"],
                cwd=self.integration,
                env=strict_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if result.returncode != 0:
                raise GatewayStartupError(
                    "Could not build the local gateway API service."
                )
            if not dist_entry.is_file():
                raise GatewayStartupError(
                    "Gateway build completed without producing apps/gateway/dist/index.js."
                )
            build_fingerprint = self._build_fingerprint(dependency_fingerprint)
            self._write_state_marker("build", build_fingerprint)

    def _fingerprint_files(self, paths: list[Path]) -> str:
        digest = hashlib.sha256()
        for path in sorted(set(paths), key=lambda item: str(item)):
            try:
                relative = path.relative_to(self.integration).as_posix()
            except ValueError:
                relative = str(path)
            digest.update(relative.encode("utf-8"))
            digest.update(b"\0")
            if path.is_file():
                digest.update(
                    hashlib.sha256(path.read_bytes()).hexdigest().encode("ascii")
                )
            else:
                digest.update(b"<missing>")
            digest.update(b"\0")
        return digest.hexdigest()

    def _dependency_fingerprint(self) -> str:
        paths = [
            self.integration / "package.json",
            self.integration / "package-lock.json",
            self.integration / "apps" / "gateway" / "package.json",
            self.integration / "apps" / "web" / "package.json",
        ]
        return self._fingerprint_files(paths)

    def _build_fingerprint(self, dependency_fingerprint: str) -> str:
        paths = [
            self.integration / "package.json",
            self.integration / "package-lock.json",
            self.integration / "tsconfig.json",
            self.integration / "apps" / "gateway" / "package.json",
            self.integration / "apps" / "gateway" / "tsconfig.json",
            self.integration / "apps" / "gateway" / "drizzle.config.ts",
            self.integration / "apps" / "gateway" / "dist" / "index.js",
        ]
        source_root = self.integration / "apps" / "gateway" / "src"
        if source_root.is_dir():
            paths.extend(path for path in source_root.rglob("*") if path.is_file())
        digest = hashlib.sha256(dependency_fingerprint.encode("ascii"))
        digest.update(self._fingerprint_files(paths).encode("ascii"))
        return digest.hexdigest()

    def _dependencies_valid(
        self,
        dependency_fingerprint: str,
        verify_marker: bool = True,
    ) -> bool:
        node_modules = self.integration / "node_modules"
        if not node_modules.is_dir():
            return False
        if not (node_modules / ".package-lock.json").is_file():
            return False
        if verify_marker:
            if self._read_state_marker("dependencies") != dependency_fingerprint:
                return False
        lock_path = self.integration / "package-lock.json"
        if not lock_path.is_file():
            return False
        try:
            lock = json.loads(lock_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return False
        packages = lock.get("packages")
        if not isinstance(packages, dict):
            return False
        for package_path in packages:
            if not package_path or not (
                package_path.startswith("node_modules/")
                or "/node_modules/" in package_path
            ):
                continue
            if not (self.integration / package_path).is_dir():
                return False
        return True

    def _state_marker_path(self) -> Path:
        return self.data_dir / ".gateway-build-state.json"

    def _read_state_marker(self, key: str) -> str:
        try:
            if self._state_marker_path().is_symlink():
                return ""
            data = json.loads(self._state_marker_path().read_text(encoding="utf-8"))
            value = data.get(key)
            return value if isinstance(value, str) else ""
        except (json.JSONDecodeError, OSError):
            return ""

    def _write_state_marker(self, key: str, value: str) -> None:
        marker = self._state_marker_path()
        marker.parent.mkdir(parents=True, exist_ok=True)
        state: dict[str, str] = {}
        try:
            existing = json.loads(marker.read_text(encoding="utf-8"))
            if isinstance(existing, dict):
                state = {
                    name: item
                    for name, item in existing.items()
                    if isinstance(name, str) and isinstance(item, str)
                }
        except (json.JSONDecodeError, OSError):
            pass
        state[key] = value
        fd, temp_name = tempfile.mkstemp(
            prefix=".gateway-build-state.",
            suffix=".tmp",
            dir=marker.parent,
        )
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as temp:
                json.dump(state, temp, sort_keys=True)
                temp.flush()
                os.fsync(temp.fileno())
            os.replace(temp_name, marker)
            os.chmod(marker, 0o600)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise

    def _gateway_environment(self) -> dict[str, str]:
        # Do not pass Ghost0's credentials, approval material, or unrelated
        # host configuration into the Gateway process. Start from only the
        # OS variables needed to locate Node and its runtime directories.
        env = {
            name: os.environ[name]
            for name in self._PROCESS_ENV_ALLOWLIST
            if name in os.environ
        }
        example = self.integration / ".env.example"
        if example.is_file():
            for key in dotenv_values(example):
                if key:
                    env.pop(key, None)
        env.update(
            {
                "PORT": str(self.port),
                "HOST": "127.0.0.1",
                "MASTER_KEY": self._runtime_master_key,
                "ENCRYPTION_KEY": self._runtime_encryption_key,
                "NODE_ENV": "development",
                "CORS_ORIGIN": f"http://127.0.0.1:{self.port}",
                "EXPOSE_BOOTSTRAP": "0",
                "ALLOW_MOCK": "0",
                "ALLOW_DEV_FALLBACK": "0",
                "DISABLE_SCHEDULER": "1",
                "PROMETHEUS_ENABLED": "0",
                "SEMANTIC_CACHE_ENABLED": "0",
                "COMPRESSION_ENABLED": "0",
                "COST_ROUTING_ENABLED": "0",
                "REDIS_URL": "",
                "DATABASE_URL": f"file:{self.data_dir / 'gateway.db'}",
                "GHOST0_GATEWAY_DATA_DIR": str(self.data_dir),
                "FALLBACK_TIERS": '[["none"]]',
                "LOG_LEVEL": "warn",
            }
        )
        return env

    def _health_ready(self) -> bool:
        data = self._get_json(
            f"http://127.0.0.1:{self.port}/health/ready",
            timeout=1,
        )
        return (
            isinstance(data, dict)
            and data.get("ready") is True
            and set(data.keys()) <= {"ready"}
        )

    def _wait_ready(self) -> bool:
        deadline = time.monotonic() + self.readiness_timeout
        while time.monotonic() < deadline:
            if self._process is not None and self._process.poll() is not None:
                return False
            if self._health_ready():
                return True
            time.sleep(0.25)
        return False

    def _discover_and_verify_key(self) -> str | None:
        if self._process is None or self._process.poll() is not None:
            return None
        key = self._runtime_master_key
        if self._valid_master_key(key) and self._verify_key(key):
            return key
        return None

    @staticmethod
    def _valid_master_key(key: str | None) -> bool:
        if not isinstance(key, str):
            return False
        return re.fullmatch(r"fgk-master-[0-9a-fA-F]{32}", key) is not None

    def _verify_key(self, key: str) -> bool:
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/v1/models",
            headers={"Authorization": f"Bearer {key}"},
        )
        try:
            with urllib.request.urlopen(request, timeout=3) as response:
                if response.status != 200:
                    return False
                data = json.loads(response.read().decode("utf-8"))
                return (
                    isinstance(data, dict)
                    and data.get("object") == "list"
                    and isinstance(data.get("data"), list)
                )
        except Exception:
            return False

    def _update_ghost_env(self, key: str) -> None:
        env_path = self.project_root / ".env"
        if env_path.is_symlink():
            raise GatewayStartupError(
                "Refusing to update a symlinked Ghost0 .env file."
            )
        original = env_path.read_text(encoding="utf-8") if env_path.exists() else ""
        lines = original.splitlines()
        updated = False
        for index, line in enumerate(lines):
            if re.match(r"^\s*GHOST0_LLM_GATEWAY_API_KEY\s*=", line):
                existing = line.split("=", 1)[1].strip().strip("\"'")
                if existing == key:
                    updated = True
                    break
                # This variable is exclusively the Gateway credential. Once
                # the live Gateway has authenticated the discovered key, update
                # a stale value so Ghost0 does not retain unusable credentials.
                lines[index] = f"GHOST0_LLM_GATEWAY_API_KEY={key}"
                updated = True
                break
        if not updated:
            lines.append(f"GHOST0_LLM_GATEWAY_API_KEY={key}")
        content = "\n".join(lines).rstrip() + "\n"
        import tempfile

        fd, temp_name = tempfile.mkstemp(
            prefix=f".{env_path.name}.", suffix=".tmp", dir=env_path.parent
        )
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as temp:
                temp.write(content)
                temp.flush()
                os.fsync(temp.fileno())
            os.replace(temp_name, env_path)
            os.chmod(env_path, 0o600)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise

    def _close_diagnostics(self) -> None:
        if self._diagnostic_file is not None:
            try:
                self._diagnostic_file.close()
            except OSError:
                pass
            self._diagnostic_file = None

    def _diagnostic_tail(self) -> str:
        if self._diagnostic_file is None:
            return ""
        try:
            self._diagnostic_file.flush()
            self._diagnostic_file.seek(0)
            tail = self._diagnostic_file.read()[-8192:]
            text = tail.decode("utf-8", errors="replace")
        except (OSError, ValueError):
            return ""
        text = re.sub(
            r"fgk-master-[0-9a-fA-F]{32}",
            "[REDACTED_GATEWAY_MASTER_KEY]",
            text,
        )
        text = re.sub(
            r"(?i)(authorization\s*[:=]\s*(?:bearer\s+)?)[^\s,;]+",
            r"\1[REDACTED]",
            text,
        )
        text = re.sub(
            r"(?i)((?:master|api|provider|access|secret|approval)[a-z0-_]*key)"
            r"(\s*[=:]\s*)[^\s]+",
            r"\1\2[REDACTED]",
            text,
        )
        text = re.sub(r"\s+", " ", text).strip()
        return f" Gateway diagnostics: {text}" if text else ""

    @staticmethod
    def _get_json(url: str, timeout: float) -> dict[str, Any] | None:
        try:
            with urllib.request.urlopen(url, timeout=timeout) as response:
                if response.status != 200:
                    return None
                data = json.loads(response.read().decode("utf-8"))
                return data if isinstance(data, dict) else None
        except Exception:
            return None
