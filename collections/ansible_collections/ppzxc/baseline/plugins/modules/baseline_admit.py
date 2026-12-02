#!/usr/bin/python
from __future__ import annotations

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import SelectError, admit_hosts

DOCUMENTATION = r"""
---
module: baseline_admit
short_description: 고른 베이스라인 대상을 인벤토리 규칙으로 확인한다
description:
  - 그룹 이름, 미등록 호스트, 제외 그룹, 허용 그룹, 최대 대수를 이 순서로 거부한다.
  - 허용 목록이 비어 있으면 전부 거부한다.
options:
  hosts:
    description: 선택 단계에서 고른 호스트 이름.
    type: list
    elements: str
    required: true
  known_hosts:
    description: 인벤토리에 있는 호스트 이름.
    type: list
    elements: str
    required: true
  group_names:
    description: 인벤토리 그룹 이름.
    type: list
    elements: str
    required: true
  allowed:
    description: provision_allowed 그룹의 호스트.
    type: list
    elements: str
    default: []
  excluded:
    description: provision_excluded 그룹의 호스트.
    type: list
    elements: str
    default: []
  max_hosts:
    description: 한 번에 허용하는 대수.
    type: int
    default: 5
author: ppzxc
"""

EXAMPLES = r"""
- name: Validate the selected hosts
  ppzxc.baseline.baseline_admit:
    hosts: "{{ baseline_plan.hosts }}"
    known_hosts: "{{ groups['all'] }}"
    group_names: "{{ groups.keys() | list }}"
    allowed: "{{ groups.provision_allowed | default([]) }}"
    excluded: "{{ groups.provision_excluded | default([]) }}"
"""

RETURN = r"""
hosts:
  description: 규칙을 통과한 호스트 이름.
  type: list
  elements: str
  returned: success
"""


def main() -> None:
    module = AnsibleModule(
        argument_spec={
            "hosts": {"type": "list", "elements": "str", "required": True},
            "known_hosts": {"type": "list", "elements": "str", "required": True},
            "group_names": {"type": "list", "elements": "str", "required": True},
            "allowed": {"type": "list", "elements": "str", "default": []},
            "excluded": {"type": "list", "elements": "str", "default": []},
            "max_hosts": {"type": "int", "default": 5},
        },
        supports_check_mode=True,
    )
    params = module.params
    try:
        admitted = admit_hosts(
            params["hosts"],
            known_hosts=params["known_hosts"],
            group_names=params["group_names"],
            allowed=params["allowed"],
            excluded=params["excluded"],
            max_hosts=params["max_hosts"],
        )
    except SelectError as error:
        module.fail_json(msg=str(error))
    module.exit_json(changed=False, hosts=admitted)


if __name__ == "__main__":
    main()
