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
이번 실행의 대상 호스트 이름. 없거나 비어 있으면 플레이가 실패한다
_Avoid_: 대상 패턴, limit

**Spec ID**:
`[ABC-NNN]` 형식. 태스크 이름과 `docs/spec/*.md` 표를 잇는 키
