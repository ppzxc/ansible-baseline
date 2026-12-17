# 명세: Docker Engine 롤(`roles/docker_engine`)

태그 `docker`, `containers`. 변수는 `baseline_docker_engine_*`. raw 경로에서는 돌지 않는다. 그룹 정책·rootless/namespace 대안·감사 경로·이미지 서명/스캔/레지스트리 신뢰 핸드오프는 `docs/docker-handoff.md`에 정리한다.

표의 모든 행은 같은 ID의 태스크 이름과 글자까지 같아야 한다. 표에 없는 ID를 태스크에 쓰거나, 태스크에 없는 ID를 표에 두면 `scripts/validate_specs.py`(와 `tests/test_spec_ids.py`)가 실패한다.

검증 열은 그 태스크를 어떻게 확인하는지다.

- `unit`: `tests/`나 `molecule/*/verify*.yml`이 그 ID를 직접 가리킨다. 검증기가 그 참조를 확인한다.
- `molecule:<시나리오>`: 그 시나리오가 verify를 갖고 이 태스크 파일을 converge로 돌린다. 검증기는 구조만 확인한다. 두 번째 실행 `changed=0`(idempotence)과 시나리오 verify가 결과를 본다.

새 태스크는 같은 변경에서 이 표에 행을 더한다.

| Spec ID | 태스크 이름 | 검증 |
| --- | --- | --- |
| [DOC-001] | Remove conflicting packages and Podman stack (RedHat/Rocky) | molecule:docker |
| [DOC-002] | Remove conflicting packages and old Docker stack (Debian/Ubuntu) | molecule:docker |
| [DOC-003] | Install Docker repository prerequisites (RedHat/Rocky) | molecule:docker |
| [DOC-003-GPG] | Import Docker GPG key (RedHat/Rocky) | unit |
| [DOC-004] | Configure Docker CE official repository (RedHat/Rocky) | unit |
| [DOC-004-CACHE] | Refresh package manager cache for Docker repository (RedHat/Rocky) | unit |
| [DOC-005] | Install Docker repository prerequisites (Debian/Ubuntu) | molecule:docker |
| [DOC-006] | Create keyrings directory for apt (Debian/Ubuntu) | molecule:docker |
| [DOC-007] | Download Docker GPG key (Debian/Ubuntu) | molecule:docker |
| [DOC-008] | Configure Docker CE repository (Debian/Ubuntu) | molecule:docker |
| [DOC-009] | Install Docker CE and Compose plugin packages | unit |
| [DOC-010] | Create /etc/docker directory | molecule:docker |
| [DOC-011] | Deploy hardened Docker daemon configuration | molecule:docker |
| [DOC-012] | Ensure Docker and containerd services are started and enabled | unit |
| [DOC-013] | Add explicitly authorized users to docker group | molecule:docker |
| [DOC-014] | Ensure dockermgmt system group exists (GID 2000) | molecule:docker |
| [DOC-015] | Ensure dockersvc system user exists (UID 2000) | molecule:docker |
| [DOC-016] | Create FHS standard service and data directories (/opt/services, /data, /backup) | molecule:docker |
| [DOC-017] | Configure POSIX default and access ACLs for docker management | molecule:docker |
| [DOC-018] | Deploy docker management session umask script (/etc/profile.d/docker_mgmt.sh) | molecule:docker |
| [DOC-019] | Add management users to dockermgmt group | molecule:docker |
| [DOC-020] | Create convenience symlinks in operator home directory | molecule:docker |
| [DOC-021] | Verify Docker GPG key fingerprint (Debian/Ubuntu) | unit |
| [DOC-022] | Ensure Docker socket group exists | unit |
| [DOC-023] | Validate Docker daemon hardening policy | unit |
| [DOC-024] | Create Docker systemd drop-in directories | unit |
| [DOC-025] | Deploy Docker socket permission drop-in | unit |
| [DOC-026] | Deploy Docker service socket permission drop-in | unit |
| [DOC-027] | Inspect the Docker socket | unit |
| [DOC-028] | Enforce Docker socket ownership and mode | unit |
| [DOC-029] | Check dockersvc docker group membership | unit |
| [DOC-030] | Remove dockersvc from docker group when not required | unit |
| [DOC-031] | Read group membership for Docker access audit | unit |
| [DOC-032] | Compute Docker group membership audit | unit |
| [DOC-033] | Report Docker group membership audit | unit |
| [DOC-034] | Prune undeclared docker group members when enabled | unit |
| [DOC-035] | Install Docker CE packages with dnf (RedHat/Rocky) | unit |
| [DOC-036] | Install Docker CE packages (Debian/Ubuntu) | unit |