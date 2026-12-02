#!/usr/bin/python
from __future__ import annotations

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import (
    SelectError,
    enabled_hosts_from_env,
    parse_targets,
    select_run,
)

DOCUMENTATION = r"""
---
module: baseline_select
short_description: 이번 베이스라인 실행의 대상과 check 여부를 정한다
description:
  - env의 C(target_hosts)가 있으면 그 호스트만 적용한다. 하나여도 되고 여러 개여도 된다.
  - C(target_hosts)가 없으면 OpenBao에서 C(baseline.enabled)가 true인 호스트 전체다.
  - OpenBao에도 없으면 인벤토리 호스트 변수 C(baseline_enabled)가 true인 호스트다.
  - 대상을 env로 주지 않은 실행은 check와 diff만 한다. 적용하려면 C(baseline_apply=true)가 있어야 한다.
options:
  target_hosts:
    description: 이번 실행의 호스트 이름. 문자 하나, 쉼표로 이은 목록, 또는 목록.
    required: false
  apply:
    description: 전체 적용 확인. true일 때만 대상 없는 실행이 호스트를 바꾼다.
    required: false
  inventory_hosts:
    description: 인벤토리에서 C(baseline_enabled)인 호스트. OpenBao에 대상이 없을 때만 쓴다.
    type: list
    elements: str
    required: false
    default: []
author: ppzxc
"""

EXAMPLES = r"""
- name: Select this run
  ppzxc.baseline.baseline_select:
    target_hosts: "{{ target_hosts | default('') }}"
    apply: "{{ baseline_apply | default(false) }}"
    inventory_hosts: []
  register: baseline_plan
"""

RETURN = r"""
hosts:
  description: 이번 실행의 호스트 이름.
  type: list
  elements: str
  returned: success
source:
  description: env, openbao, inventory 중 어디 순위가 정했는지.
  type: str
  returned: success
check_only:
  description: true면 이 실행은 check와 diff만 한다.
  type: bool
  returned: success
"""


def main() -> None:
    module = AnsibleModule(
        argument_spec={
            "target_hosts": {"type": "raw", "required": False, "default": None},
            "apply": {"type": "raw", "required": False, "default": None},
            "inventory_hosts": {"type": "list", "elements": "str", "default": []},
        },
        supports_check_mode=True,
    )
    params = module.params
    try:
        names = parse_targets(params["target_hosts"])
        openbao = [] if names else enabled_hosts_from_env()
        plan = select_run(params["target_hosts"], params["apply"], openbao, params["inventory_hosts"] or [])
    except SelectError as error:
        module.fail_json(msg=str(error))
    module.exit_json(changed=False, **plan)


if __name__ == "__main__":
    main()
