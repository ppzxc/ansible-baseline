# 프로비저닝 완료 표식

서버 초기 구성이 끝났다는 판정은 하나다. **Automation Identity로 관리 계정 SSH 접속이 되면 서버 초기 구성이 완료된 것이다.**

이 판정은 부트스트랩과 관리 접속 중 무엇을 고를지 정한다. `resolve_connection`(`module_utils/resolve.py`)이 아래 표를 그대로 따르고, `tests/test_completion_marker.py`가 표의 각 행을 그 함수에 넣어 본다.

| Spec ID | Automation Identity 관리 계정 접속 | `bootstrap_credential` | 접속 방식(`mode`) | 완료 | 계정 |
| --- | --- | --- | --- | --- | --- |
| [MARKER-001] | 된다 | 상관없음 | `identity` | 예 | `admin_credential` |
| [MARKER-002] | 안 된다 | 있다 | `bootstrap` | 아니오 | `bootstrap_credential` |
| [MARKER-003] | 안 된다 | 없다 | `[ACCESS-MISSING]`로 실패 | 아니오 | 없음 |

`ansible-provisioning` 저장소의 설치 전 확인(MON-020)도 이 표를 출처로 쓴다. 두 저장소는 "완료"를 같은 뜻으로 읽고, 이 표가 바뀌면 그 확인도 함께 바뀐다. 그 저장소는 이 변경에서 고치지 않는다.

관리 계정은 `common` 롤(태그 `common`, `base`)이 만든다. 롤이 계정과 키를 만든 뒤 다음 실행의 접속 해석이 `identity`를 고르는지는 `molecule/common/verify.yml`이 가짜 표식(계정과 키가 있다)으로 확인한다. 실제 SSH 접속 시험은 이 저장소에 없다.
