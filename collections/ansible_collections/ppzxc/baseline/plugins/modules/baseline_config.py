#!/usr/bin/python
from __future__ import annotations

import os
import urllib.request

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.ppzxc.baseline.plugins.module_utils.connection import openbao_reader
from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import SelectError, openbao_from_env
from ansible_collections.ppzxc.baseline.plugins.module_utils.settings import (
    read_setting_documents,
    resolve_options,
)

DOCUMENTATION = r"""
---
module: baseline_config
short_description: OpenBao와 환경 변수에서 베이스라인 옵션의 유효 값을 계산한다
description:
  - 순위는 ENV, OpenBao 호스트 Asset C(baseline.options), OpenBao 공통 문서, Inventory, 롤 기본값이다.
  - 이 모듈은 OpenBao와 Inventory까지의 명시 값만 반환한다. 값이 없으면 롤 기본값이 그대로 쓰인다.
  - 비밀 옵션은 ENV와 OpenBao secret 문서만 읽는다. Inventory에 있으면 값을 출력하지 않고 실패한다.
  - 결과에 비슷한 값이 들어갈 수 있으므로 호출 태스크는 C(no_log: true)를 써야 한다.
options:
  host:
    description: Asset 관리번호(인벤토리 호스트 이름).
    type: str
    required: true
  inventory:
    description: 인벤토리와 extra vars에서 온 baseline_* 값.
    type: dict
    default: {}
  use_fake:
    description: 가짜 OpenBao 문서를 쓴다.
    type: bool
    default: false
  fake_common:
    description: 가짜 공통 문서.
    type: dict
    default: {}
  fake_host:
    description: 가짜 호스트 baseline.options.
    type: dict
    default: {}
  fake_secret_common:
    description: 가짜 공통 비밀 문서.
    type: dict
    default: {}
  fake_secret_host:
    description: 가짜 호스트 비밀 문서.
    type: dict
    default: {}
author: ppzxc
"""

RETURN = r"""
settings:
  description: 해석된 옵션 값. 명시 계층에 값이 없는 키는 빠진다.
  type: dict
  returned: success
"""


def load_documents(params: dict, reader_factory) -> dict:
    if params["use_fake"]:
        return {
            "common": params["fake_common"],
            "host": params["fake_host"],
            "secret_common": params["fake_secret_common"],
            "secret_host": params["fake_secret_host"],
        }
    reader = reader_factory()
    return dict(read_setting_documents(reader, params["host"]))


def main() -> None:
    module = AnsibleModule(
        argument_spec={
            "host": {"type": "str", "required": True},
            "inventory": {"type": "dict", "default": {}},
            "use_fake": {"type": "bool", "default": False},
            "fake_common": {"type": "dict", "default": {}},
            "fake_host": {"type": "dict", "default": {}},
            "fake_secret_common": {"type": "dict", "default": {}},
            "fake_secret_host": {"type": "dict", "default": {}},
        },
        supports_check_mode=True,
    )
    params = module.params
    try:
        docs = load_documents(
            params,
            lambda: openbao_reader(urllib.request.urlopen, openbao_from_env()),
        )
        settings = resolve_options(
            env=os.environ,
            openbao_common=docs["common"],
            openbao_host=docs["host"],
            openbao_secret_common=docs["secret_common"],
            openbao_secret_host=docs["secret_host"],
            inventory=params["inventory"],
        )
    except SelectError as error:
        module.fail_json(msg=str(error))
    module.exit_json(changed=False, settings=settings)


if __name__ == "__main__":
    main()
