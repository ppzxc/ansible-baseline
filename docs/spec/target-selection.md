# 대상 선택 고정 표

이 실행이 어느 호스트에 닿는지, 그 실행이 호스트를 바꿔도 되는지는 이 표 하나다. `tests/test_target_selection_table.py`가 표의 각 행을 `select_run`, `parse_targets`, `admit_hosts`(`module_utils/select_run.py`)에 넣어 본다. 행을 더하거나 고치면 코드가 그대로 따라야 하고, 코드를 바꾸면 이 표가 먼저 바뀌어야 한다.

순위는 env `target_hosts`, OpenBao Asset 문서의 `baseline.enabled`, 인벤토리 변수 `baseline_enabled`다. env에 이름이 있으면 그 호스트만 적용한다. 없으면 OpenBao의 표시된 호스트 전체이고, 거기에도 없으면 인벤토리다. 이 넓은 실행은 `baseline_apply=true`가 있어야 적용하고, 아니면 check와 diff만 한다.

표의 값은 JSON이다. `null`은 값을 주지 않은 것이다.

## 선택

| Spec ID | `target_hosts` | `baseline_apply` | OpenBao 표시 | 인벤토리 표시 | 대상 | 출처 | check만 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [SELECT-001] | `"host-a"` | `null` | `["host-a", "host-b"]` | `["host-c"]` | `["host-a"]` | `env` | `false` |
| [SELECT-002] | `"host-a, host-b,host-a"` | `false` | `["host-c"]` | `[]` | `["host-a", "host-b"]` | `env` | `false` |
| [SELECT-003] | `["host-b", "host-a"]` | `"false"` | `["host-c"]` | `[]` | `["host-b", "host-a"]` | `env` | `false` |
| [SELECT-004] | `"host-a"` | `true` | `["host-c"]` | `[]` | `["host-a"]` | `env` | `false` |
| [SELECT-005] | `""` | `null` | `["host-b", "host-a"]` | `["host-c"]` | `["host-b", "host-a"]` | `openbao` | `true` |
| [SELECT-006] | `null` | `true` | `["host-a"]` | `["host-c"]` | `["host-a"]` | `openbao` | `false` |
| [SELECT-007] | `"  "` | `false` | `[]` | `["host-c", "host-c"]` | `["host-c"]` | `inventory` | `true` |
| [SELECT-008] | `null` | `"yes"` | `[]` | `["host-c"]` | `["host-c"]` | `inventory` | `false` |
| [SELECT-009] | `null` | `null` | `[]` | `[]` | 거부 | `baseline 대상이 없습니다` | |
| [SELECT-010] | `null` | `"maybe"` | `["host-a"]` | `[]` | 거부 | `baseline_apply는 true 또는 false여야 합니다` | |

## 이름 검증

env에 준 이름은 호스트 이름만 받는다. 그룹 이름은 다음 표(허용 확인)에서 거부한다.

| Spec ID | `target_hosts` | 결과 |
| --- | --- | --- |
| [NAME-001] | `"all"` | 거부: `호스트 이름만 받습니다` |
| [NAME-002] | `"host-a,"` | 거부: `빈 항목이 있습니다` |
| [NAME-003] | `"host-a,,host-b"` | 거부: `빈 항목이 있습니다` |
| [NAME-004] | `"host a"` | 거부: `호스트 이름만 받습니다` |
| [NAME-005] | `"host-*"` | 거부: `호스트 이름만 받습니다` |
| [NAME-006] | `"!host-a"` | 거부: `호스트 이름만 받습니다` |
| [NAME-007] | `"host-a:host-b"` | 거부: `호스트 이름만 받습니다` |
| [NAME-008] | `"host-a&host-b"` | 거부: `호스트 이름만 받습니다` |
| [NAME-009] | `[1]` | 거부: `호스트 이름이어야 합니다` |
| [NAME-010] | `{"a": 1}` | 거부: `쉼표로 이은 목록이어야 합니다` |

## 허용 확인

호스트에 닿기 전에 고른 이름을 인벤토리 규칙으로 확인한다. 첫 실패에서 멈추고, 순서는 그룹 이름, 미등록 호스트, 제외 그룹, 허용 그룹, 최대 대수다. 제외 그룹(`provision_excluded`)은 허용 그룹(`provision_allowed`)보다 우선하고, 허용 목록이 비면 전부 거부한다. 최대 대수의 기본은 5(`provision_max_hosts`)다.

열 순서: 고른 이름, 인벤토리 호스트, 인벤토리 그룹 이름, 허용, 제외, 최대 대수.

| Spec ID | 입력 | 결과 |
| --- | --- | --- |
| [ADMIT-001] | `["host-a"]`, `["host-a", "host-b"]`, `["servers"]`, `["host-a"]`, `[]`, `5` | `["host-a"]` |
| [ADMIT-002] | `["servers"]`, `["host-a"]`, `["servers"]`, `["host-a"]`, `[]`, `5` | 거부: `인벤토리 그룹 이름이 있습니다` |
| [ADMIT-003] | `["host-z"]`, `["host-a"]`, `["servers"]`, `["host-a"]`, `[]`, `5` | 거부: `인벤토리에 없는 호스트` |
| [ADMIT-004] | `["host-a"]`, `["host-a"]`, `["servers"]`, `["host-a"]`, `["host-a"]`, `5` | 거부: `provision_excluded` |
| [ADMIT-005] | `["host-a"]`, `["host-a", "host-b"]`, `["servers"]`, `["host-b"]`, `[]`, `5` | 거부: `허용 목록(provision_allowed)에 없는 호스트` |
| [ADMIT-006] | `["host-a"]`, `["host-a"]`, `["servers"]`, `[]`, `[]`, `5` | 거부: `허용 목록(provision_allowed)에 없는 호스트` |
| [ADMIT-007] | `["host-a", "host-b"]`, `["host-a", "host-b"]`, `["servers"]`, `["host-a", "host-b"]`, `[]`, `1` | 거부: `상한을 초과했습니다` |
| [ADMIT-008] | `["host-a", "host-b"]`, `["host-a", "host-b"]`, `["servers"]`, `["host-a", "host-b"]`, `[]`, `2` | `["host-a", "host-b"]` |
| [ADMIT-009] | `["host-a"]`, `["host-a"]`, `["servers"]`, `["host-a"]`, `[]`, `true` | 거부: `provision_max_hosts는 정수여야 합니다` |
