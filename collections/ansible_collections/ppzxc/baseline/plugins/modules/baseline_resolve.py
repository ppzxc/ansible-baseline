#!/usr/bin/python
from __future__ import annotations

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.ppzxc.baseline.plugins.module_utils.resolve import resolve_connection
from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import SelectError

DOCUMENTATION = r"""
---
module: baseline_resolve
short_description: 가짜 OpenBao 문서에서 ssh 접속 사실을 고른다
description:
  - access 절이 없으면 C([ACCESS-MISSING])으로 실패한다.
  - 반환 값에는 계정 이름, 주소, 포트만 있다.
options:
  asset:
    description: Asset 문서.
    type: dict
    required: true
  endpoints:
    description: Endpoint 문서. ssh 키만 본다.
    type: dict
    required: true
  credentials:
    description: Credential 문서. 반환하지 않는다.
    type: dict
    required: true
  admin_ready:
    description: Automation Identity로 관리 계정 SSH 접속이 되는가(프로비저닝 완료 표식).
    type: bool
    default: true
author: ppzxc
"""

EXAMPLES = r"""
- name: Resolve the fake connection
  ppzxc.baseline.baseline_resolve:
    asset: "{{ baseline_fake_openbao[inventory_hostname].asset }}"
    endpoints: "{{ baseline_fake_openbao[inventory_hostname].endpoints }}"
    credentials: "{{ baseline_fake_openbao[inventory_hostname].credentials }}"
"""

RETURN = r"""
user:
  description: 관리 계정 이름.
  type: str
  returned: success
address:
  description: ssh 주소.
  type: str
  returned: success
port:
  description: ssh 포트.
  type: int
  returned: success
mode:
  description: C(identity)는 관리 계정, C(bootstrap)은 최초 접속 계정이다.
  type: str
  returned: success
"""


def main() -> None:
    module = AnsibleModule(
        argument_spec={
            "asset": {"type": "dict", "required": True},
            "endpoints": {"type": "dict", "required": True},
            "credentials": {"type": "dict", "required": True},
            "admin_ready": {"type": "bool", "default": True},
        },
        supports_check_mode=True,
    )
    params = module.params
    try:
        plan = resolve_connection(
            params["asset"], params["endpoints"], params["credentials"], admin_ready=params["admin_ready"]
        )
    except SelectError as error:
        module.fail_json(msg=str(error))
    module.exit_json(changed=False, **plan)


if __name__ == "__main__":
    main()
