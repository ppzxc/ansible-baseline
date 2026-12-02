"""진입 플레이가 태그를 건너뛰지 않고, access 절이 없으면 실패하는지."""

from __future__ import annotations

import os
import subprocess
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENV = {**os.environ, "ANSIBLE_NOCOLOR": "1", "PY_COLORS": "0"}


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["uv", "run", "ansible-playbook", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env=ENV,
        timeout=120,
        check=False,
    )


def test_arbitrary_tags_still_validate_resolve_and_clean_up(tmp_path: Path) -> None:
    extra = tmp_path / "fake.yml"
    extra.write_text(
        textwrap.dedent(
            """
            baseline_fake_openbao:
              host-a:
                asset:
                  access:
                    admin_credential: admin
                endpoints:
                  ssh:
                    address: 192.0.2.10
                    port: 22
                credentials:
                  admin:
                    username: baseline-admin
            """
        ).lstrip(),
        encoding="utf-8",
    )
    result = _run("site.yml", "-e", "target_hosts=host-a", "-e", f"@{extra}", "--tags", "never-used")
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    for task in ("Validate the selected hosts", "Resolve the fake connection", "Clean up the temporary key"):
        assert task in output, output
    key = Path(os.environ.get("TMPDIR", "/tmp")) / "baseline-host-a.key"
    assert not key.exists()


def test_missing_access_fails_without_the_planted_secret(tmp_path: Path) -> None:
    planted = "planted-password-value"
    inventory = tmp_path / "hosts.yml"
    inventory.write_text(
        textwrap.dedent(
            """
            all:
              children:
                provision_allowed:
                  hosts:
                    noaccess:
                      ansible_connection: local
            """
        ).lstrip(),
        encoding="utf-8",
    )
    extra = tmp_path / "fake.yml"
    extra.write_text(
        textwrap.dedent(
            f"""
            baseline_fake_openbao:
              noaccess:
                asset: {{}}
                endpoints:
                  ssh:
                    address: 192.0.2.20
                    port: 22
                credentials:
                  admin:
                    username: baseline-admin
                    password: {planted}
            """
        ).lstrip(),
        encoding="utf-8",
    )
    result = _run("-i", str(inventory), "site.yml", "-e", "target_hosts=noaccess", "-e", f"@{extra}")
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "[ACCESS-MISSING]" in output, output
    assert planted not in output
