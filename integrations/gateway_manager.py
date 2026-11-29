from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any

from dotenv import dotenv_values


class GatewayStartupError(RuntimeError):
    pass


class GatewayManager:
    EXPECTED_COMMIT = "180ca2b0f1ee68360d003f56b95260c856e00101"
    MINIMUM_NODE_VERSION = (22, 19, 0)
    _PROCESS_ENV_ALLOWLIST = (
        "PATH", "HOME", "USERPROFILE", "TMP", "TEMP", "TMPDIR",
        "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "APPDATA",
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

    def start(self) -> str:
        self._validate_version()
        node = shutil.which("node")
        npm = shutil.which("npm")
        if not node or not npm:
            raise GatewayStartupError(
                "Local gateway requires Node.js >=22.19.0 and npm >=10."
            )
        self._validate_node_versions(node, npm)
        if self.data_dir.is_symlink():
            raise GatewayStartupError("Gateway data directory must not be a symlink.")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.data_dir, 0o700)

        if self._health_ready():
            key = self._discover_and_verify_key()
            if key:
                self._update_ghost_env(key)
                os.environ["GHOST0_LLM_GATEWAY_API_KEY"] = key
                return key
            raise GatewayStartupError(
                "An existing local gateway was reachable, but no valid gateway "
                "MASTER_KEY could be discovered or verified."
            )

        env = self._gateway_environment()
        self._install_and_build(npm, env)
        try:
            self._process = subprocess.Popen(
                [npm, "run", "start:gateway", "--silent"],
                cwd=self.integration,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError as error:
            raise GatewayStartupError(
                "Could not start the local gateway process."
            ) from error

        if not self._wait_ready():
            self.stop()
            raise GatewayStartupError(
                "Local gateway did not become ready within the startup timeout."
            )
        if self._process.poll() is not None:
            raise GatewayStartupError(
                "Local gateway process exited during startup."
            )

        key = self._discover_and_verify_key()
        if not key:
            self.stop()
            raise GatewayStartupError(
                "Gateway started but did not persist a valid usable MASTER_KEY."
            )
        self._update_ghost_env(key)
        os.environ["GHOST0_LLM_GATEWAY_API_KEY"] = key
        return key

    def stop(self) -> None:
        process = self._process
        if process is None:
            return
        if process.poll() is None:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGTERM)
            else:
                process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                if os.name == "posix":
                    os.killpg(process.pid, signal.SIGKILL)
                else:
                    process.kill()
        self._process = None

    def close(self) -> None:
        self.stop()

    def _validate_version(self) -> None:
        if not (self.integration / ".git").exists():
            raise GatewayStartupError(
                "The gateway submodule is missing at integrations/"
                "app-free-llm-gateway."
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
        npm_match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:[-+].*)?", npm_result.stdout.strip())
        if (
            node_result.returncode != 0
            or npm_result.returncode != 0
            or node_match is None
            or npm_match is None
            or tuple(map(int, node_match.groups()[:3])) < GatewayManager.MINIMUM_NODE_VERSION
            or int(npm_match.group(1)) < 10
        ):
            raise GatewayStartupError(
                "The local gateway requires Node.js >=22.19.0 and npm >=10 "
                f"(detected Node.js {node_result.stdout.strip() or 'missing'}, "
                f"npm {npm_result.stdout.strip() or 'missing'})."
            )

    def _install_and_build(self, npm: str, env: dict[str, str]) -> None:
        if not (self.integration / "node_modules").is_dir():
            result = subprocess.run(
                [npm, "ci", "--no-audit", "--no-fund"],
                cwd=self.integration,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if result.returncode != 0:
                raise GatewayStartupError(
                    "Could not install the local gateway dependencies."
                )
        dist_entry = (
            self.integration / "apps" / "gateway" / "dist" / "index.js"
        )
        if not dist_entry.is_file():
            result = subprocess.run(
                [npm, "run", "build:gateway"],
                cwd=self.integration,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if result.returncode != 0:
                raise GatewayStartupError(
                    "Could not build the local gateway API service."
                )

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
        env.update({
            "PORT": str(self.port),
            "HOST": "127.0.0.1",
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
            "FALLBACK_TIERS": '[[\"none\"]]',
            "LOG_LEVEL": "warn",
        })
        return env

    def _health_ready(self) -> bool:
        return self._get_json(
            f"http://127.0.0.1:{self.port}/health/ready",
            timeout=1,
        ) is not None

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
        candidates = [
            os.environ.get("GHOST0_LLM_GATEWAY_API_KEY"),
            str(dotenv_values(self.project_root / ".env").get(
                "GHOST0_LLM_GATEWAY_API_KEY"
            ) or ""),
            str(dotenv_values(
                self.integration / ".env"
            ).get("MASTER_KEY") or ""),
        ]
        key_files = [
            self.key_file,
            self.integration / "apps" / "gateway" / "data" / ".gateway-keys.json",
            self.integration / "data" / ".gateway-keys.json",
        ]
        for key_file in key_files:
            if not key_file.is_file():
                continue
            try:
                if key_file.is_symlink():
                    continue
                data = json.loads(key_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    candidates.append(str(data.get("MASTER_KEY") or ""))
            except (json.JSONDecodeError, OSError):
                pass
        for candidate in candidates:
            if self._valid_master_key(candidate) and self._verify_key(candidate):
                return candidate
        return None

    @staticmethod
    def _valid_master_key(key: str | None) -> bool:
        if not isinstance(key, str):
            return False
        return (
            re.fullmatch(r"fgk-master-[0-9a-fA-F]{32}", key) is not None
        )

    def _verify_key(self, key: str) -> bool:
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/v1/models",
            headers={"Authorization": f"Bearer {key}"},
        )
        try:
            with urllib.request.urlopen(request, timeout=3) as response:
                return response.status == 200
        except Exception:
            return False

    def _update_ghost_env(self, key: str) -> None:
        env_path = self.project_root / ".env"
        if env_path.is_symlink():
            raise GatewayStartupError("Refusing to update a symlinked Ghost0 .env file.")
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

        fd, temp_name = tempfile.mkstemp(prefix=f".{env_path.name}.", suffix=".tmp", dir=env_path.parent)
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

    @staticmethod
    def _get_json(url: str, timeout: float) -> dict[str, Any] | None:
        try:
            with urllib.request.urlopen(url, timeout=timeout) as response:
                data = json.loads(response.read().decode("utf-8"))
                return data if isinstance(data, dict) else None
        except Exception:
            return None
