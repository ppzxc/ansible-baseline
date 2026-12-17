# 명세: 접근 제어 롤(`roles/access_security`)

태그 `access`, `openbao`, `boundary`, `ssh-ca`. 변수는 `baseline_access_security_*`.

표의 모든 행은 같은 ID의 태스크 이름과 글자까지 같아야 한다. 표에 없는 ID를 태스크에 쓰거나, 태스크에 없는 ID를 표에 두면 `scripts/validate_specs.py`(와 `tests/test_spec_ids.py`)가 실패한다.

검증 열은 그 태스크를 어떻게 확인하는지다.

- `unit`: `tests/`나 `molecule/*/verify*.yml`이 그 ID를 직접 가리킨다. 검증기가 그 참조를 확인한다.
- `molecule:<시나리오>`: 그 시나리오가 verify를 갖고 이 태스크 파일을 converge로 돌린다. 검증기는 구조만 확인한다. 두 번째 실행 `changed=0`(idempotence)과 시나리오 verify가 결과를 본다.

새 태스크는 같은 변경에서 이 표에 행을 더한다.

| Spec ID | 태스크 이름 | 검증 |
| --- | --- | --- |
| [ACC-001] | Skip access security if disabled | molecule:fast |
| [ACC-002] | Warn that this OpenSSH cannot trust a CA (CentOS 6) | molecule:fast |
| [ACC-003] | Ensure the ssh configuration directory exists | unit |
| [ACC-004] | Deploy the OpenBao SSH CA public key | unit |
| [ACC-005] | Ensure the AuthorizedPrincipals directory exists | unit |
| [ACC-006] | Create the principals file of each admin account | unit |
| [ACC-007] | Configure sshd to trust the OpenBao CA keys and the AuthorizedPrincipals files | unit |
| [ACC-008] | Create the Boundary target metadata directory | molecule:fast |
| [ACC-009] | Write the Boundary target node metadata | molecule:fast |
| [ACC-009-CHECK] | Check for existing Boundary target node metadata | molecule:fast |
| [ACC-009-READ] | Read the existing metadata to keep the original provisioned_at | molecule:fast |
| [ACC-009-TIME] | Pick the provisioned_at value | molecule:fast |
| [ACC-010] | Validate the automation host key verification policy | unit |
