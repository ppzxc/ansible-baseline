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
`[ABC-NNN]` 형식. 태스크 이름과 `docs/spec/*.md` 표를 잇는 키
