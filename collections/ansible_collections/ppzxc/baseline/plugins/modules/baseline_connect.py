#!/usr/bin/python
from __future__ import annotations

import urllib.request

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.ppzxc.baseline.plugins.module_utils.connection import (
    openbao_reader,
    read_connection,
    write_key,
)
from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import SelectError, openbao_from_env

DOCUMENTATION = r"""
---
module: baseline_connect
short_description: OpenBao 문서에서 호스트의 SSH 접속 사실을 읽고 개인키를 임시 파일로 쓴다
description:
  - 제어 노드에서 돈다. 주소와 인증은 환경 변수 C(VAULT_ADDR), C(VAULT_ROLE_ID), C(VAULT_SECRET_ID)(또는 C(VAULT_TOKEN))이다.
  - 실패해도 모듈은 실패하지 않고 C(error)에 경로와 키 이름만 담아 돌려준다. 호출하는 태스크는 no_log이고 다음 태스크가 C(error)를 보여 준다.
  - C(private_key)와 C(become_password)는 비밀이다.
options:
  host:
    description: Asset 관리번호(인벤토리 호스트 이름).
    type: str
    required: true
  key_path:
    description: 개인키를 쓸 파일. 0600이다.
    type: path
    required: true
author: ppzxc
"""

EXAMPLES = r"""
- name: Read the connection facts
  ppzxc.baseline.baseline_connect:
    host: "{{ inventory_hostname }}"
    key_path: "/tmp/baseline-{{ inventory_hostname }}.key"
  register: baseline_connection
  no_log: true
"""

RETURN = r"""
error:
  description: 실패 사유(문서 경로와 키 이름만). 성공이면 빈 문자열.
  type: str
  returned: always
address:
  description: ssh 주소.
  type: str
  returned: success
port:
  description: ssh 포트.
  type: int
  returned: success
user:
  description: 관리 계정 이름.
  type: str
  returned: success
python_interpreter:
  description: 원격 Python 경로. 기본 C(/usr/bin/python3), Asset 문서 C(access.python_interpreter)가 있으면 그 값.
  type: str
  returned: success
become_method:
  description: 승격 방식. 없으면 빈 문자열.
  type: str
  returned: success
"""


def main() -> None:
    module = AnsibleModule(
        argument_spec={"host": {"type": "str", "required": True}, "key_path": {"type": "path", "required": True}},
        supports_check_mode=True,
    )
    host, key_path = module.params["host"], module.params["key_path"]
    try:
        reader = openbao_reader(urllib.request.urlopen, openbao_from_env())
        facts = read_connection(reader, host)
        write_key(key_path, facts.pop("private_key"))
    except SelectError as error:
        module.exit_json(changed=False, error=str(error))
    module.exit_json(changed=False, error="", **facts)


if __name__ == "__main__":
    main()
