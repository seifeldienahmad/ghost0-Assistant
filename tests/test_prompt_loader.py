import pytest

from prompt.loader import PromptLoader


def test_default_prompt_loads_outside_repository(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)

    prompt = PromptLoader().load("ghost0")

    assert "You are Ghost0." in prompt


def test_prompt_name_cannot_escape_prompt_directory():
    with pytest.raises(ValueError, match="file name"):
        PromptLoader().load("../outside")
