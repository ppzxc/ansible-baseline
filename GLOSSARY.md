# 베이스라인

이 저장소에서 쓰는 말. 코드, 테스트, 이슈, 커밋에서 이 말을 그대로 쓴다.

## Language

**베이스라인(baseline)**:
서버 초기 구성. 컬렉션 이름은 `ppzxc.baseline`이다
_Avoid_: 프로비저닝 일반, 배포

**롤(Role)**:
초기 구성의 한 부분을 적용하는 Ansible 롤. `ppzxc.baseline`의 `roles/<이름>/`에 둔다
_Avoid_: 플레이북 조각

**실행(Run)**:
`site.yml` 또는 `playbooks/baseline.yml` 한 번
_Avoid_: 작업, 잡

**target_hosts**:
이번 실행의 호스트 이름. env로 하나 또는 쉼표로 여러 개를 주면 그 호스트만 적용한다. 없으면 OpenBao에서 `baseline.enabled`가 true인 호스트 전체이고, 거기에도 없으면 인벤토리 변수 `baseline_enabled`다
_Avoid_: 대상 패턴, limit

**baseline.enabled**:
OpenBao Asset 문서(`inventory/assets/<호스트>`)의 적용 대상 표시. true면 베이스라인을 적용할 예정이거나 이미 적용한 서버다
_Avoid_: 인벤토리 그룹

**baseline_apply**:
env에 대상을 주지 않은 실행을 실제로 적용하는 값. true가 아니면 그 실행은 check와 diff만 한다
_Avoid_: enabled

**Spec ID**:
`[ABC-NNN]` 형식. 태스크 이름과 `docs/spec/<롤>.md` 표를 잇는 키. `scripts/validate_specs.py`가 1:1을 본다

**서버 초기 구성**:
**베이스라인**과 같은 말이다. 호스트를 운영에 쓰기 전에 기본 OS, 계정, SSH, 방화벽, 감사, 접근 제어를 맞추는 일에 이 이름을 쓴다. 끝난 뒤에 에이전트 설치가 온다
_Avoid_: 배포

**Raw Provisioning Path**:
python3가 없는 CentOS 6/7 호스트용 경로. `ansible.builtin.raw`로 같은 설정을 맞춘다. `raw_provisioning_path`가 있으면 그 값이, 없으면 `/etc/redhat-release`가 판별한다. `--check`에서는 변경 태스크를 건너뛴다
_Avoid_: 레거시 경로

**Automation Identity**:
자동화가 호스트에 접속할 때 쓰는 관리 계정과 키. 이 계정으로 SSH 접속이 되면 서버 초기 구성이 끝난 것이다(프로비저닝 완료 표식)
_Avoid_: 서비스 계정, root

**Audit Watch Key**:
auditd 규칙이 남기는 키. 키 집합과 규칙 모양은 `docs/spec/audit-watch-keys.md` 표 하나다. 표에 없는 키는 테스트가 막는다
_Avoid_: 감사 태그

**FUNA Cluster**:
인벤토리 그룹 `funa_cluster`에 속한 호스트 묶음. 이 호스트에만 `/etc/funa-cluster/` 환경 파일을 만든다. 비밀 파일은 `0640 root:dockermgmt`다
_Avoid_: FUNA 서버 전체
