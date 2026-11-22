from __future__ import annotations

from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parent.parent


class PromptLoader:
    def __init__(self, prompts_dir: str | Path = "prompt/prompts") -> None:
        path = Path(prompts_dir)
        self._prompts_dir = path if path.is_absolute() else _PROJECT_ROOT / path

    def load(self, name: str) -> str:
        if not name or Path(name).name != name:
            raise ValueError("Prompt name must be a non-empty file name.")

        prompt_path = self._prompts_dir / f"{name}.md"

        if not prompt_path.exists():
            raise FileNotFoundError(
                f"Prompt '{name}' not found: {prompt_path}"
            )

        return prompt_path.read_text(encoding="utf-8")