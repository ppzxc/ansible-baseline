"""설정 해석 관문을 실제 Ansible 실행으로 확인한다: 가짜 OpenBao 문서와 Inventory 우선순위, 타입 보존."""

from __future__ import annotations

import os
import subprocess
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENV = {**os.environ, "ANSIBLE_NOCOLOR": "1", "PY_COLORS": "0"}


def test_baseline_config_module_reads_fake_documents_and_preserves_types(tmp_path: Path) -> None:
    playbook = tmp_path / "gate.yml"
    playbook.write_text(
        textwrap.dedent(
            """
            - name: Resolve fake OpenBao settings
              hosts: localhost
              gather_facts: false
              connection: local
              vars:
                baseline_fake_common_options:
                  baseline_common_timezone: UTC
                  baseline_common_packages: [jq, vim]
                  baseline_common_ntp_servers: [time-a.example.com]
              tasks:
                - name: Resolve settings
                  ppzxc.baseline.baseline_config:
                    host: host-a
                    use_fake: true
                    inventory:
                      baseline_common_timezone: inventory-tz
                      baseline_common_ntp_servers: [time-b.example.com]
                    fake_common: "{{ baseline_fake_common_options }}"
                    fake_host:
                      baseline_common_timezone: Asia/Seoul
                  register: result
                  no_log: true

                - name: Check the resolved values
                  ansible.builtin.assert:
                    that:
                      - result.settings.baseline_common_timezone == 'Asia/Seoul'
                      - result.settings.baseline_common_packages == ['jq', 'vim']
                      - result.settings.baseline_common_ntp_servers == ['time-a.example.com']
                    quiet: true

                - name: Apply the resolved values as facts
                  ansible.builtin.set_fact:
                    "{{ item.key }}": "{{ item.value }}"
                  loop: "{{ result.settings | dict2items }}"
                  loop_control:
                    label: "{{ item.key }}"
                  no_log: true

                - name: Check facts keep their list type
                  ansible.builtin.assert:
                    that:
                      - baseline_common_packages == ['jq', 'vim']
                      - baseline_common_timezone == 'Asia/Seoul'
                    quiet: true
            """
        ).lstrip(),
        encoding="utf-8",
    )
    result = subprocess.run(
        ["uv", "run", "ansible-playbook", "-i", "localhost,", str(playbook)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env=ENV,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Check the resolved values" in result.stdout
    assert "Check facts keep their list type" in result.stdout
