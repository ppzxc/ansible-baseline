# Docker 호스트 핸드오프: 계정·그룹 정책, 감사 경로, 공급망

`roles/docker_engine`은 Docker Engine 설치·패키지 버전 정책·GPG 지문 검증·`daemon.json` 하드닝·socket 권한·ADR-0002 디렉터리/계정 규약·그룹 감사까지만 담당한다. 컨테이너 이미지 빌드·서명·스캔·레지스트리 신뢰와 rootless 배포는 아래 핸드오프 계층이 맡는다.

## 1. 조직 표준 ADR-0002 유지 범위

- `dockermgmt`(GID 2000)는 Compose·데이터 운영 그룹, `dockersvc`(UID 2000)는 서비스 계정이다.
- `/opt/services`, `/data`, `/backup` 소유·권한, `dockermgmt` POSIX access/default ACL, `/etc/profile.d/docker_mgmt.sh` umask, 홈 디렉터리 심볼릭 링크는 기존 규약을 그대로 유지한다.
- `dockermgmt` 구성원은 `tier`가 `admin`/`operator`인 계정과 `docker: true`를 명시한 계정이다. `docker` 그룹 구성원은 아래 최소 권한 정책으로 분리한다.

## 2. Docker 사용자·그룹 최소 권한 정책

Docker 데몬 socket 접근은 호스트 root와 사실상 동등하다. 두 그룹을 분리한다.

| 그룹 | 목적 | 기본 구성원 |
| --- | --- | --- |
| `docker` (`baseline_docker_engine_socket_group`) | `dockerd`·`/run/docker.sock` 접근 | `baseline_docker_engine_require_explicit_docker_access: true`이면 계정 문서에 `docker: true`를 명시한 계정만 |
| `dockermgmt` (`baseline_docker_engine_mgmt_group`) | Compose·데이터 운영 | `tier`가 `admin`/`operator`인 계정과 `docker: true` 명시 계정 |

- 기본값 `baseline_docker_engine_require_explicit_docker_access: true`에서는 `tier: admin`/`operator`라는 이유만으로 `docker` 그룹에 넣지 않는다(DOC-013). `false`는 기존 호환 동작으로, `docker` 키가 없는 계정에 한해 tier fallback을 허용한다.
- DOC-019는 `dockermgmt` 그룹만 관리하며 `docker` 그룹을 함께 부여하지 않는다.
- `dockersvc`는 `dockermgmt`에 속하고 기본적으로 `docker` 그룹에 넣지 않는다(`baseline_docker_engine_dockersvc_in_docker_group: false`). 서비스 계정의 `docker` 그룹 가입 여부는 `baseline_common_accounts`의 별도 선언보다 이 옵션이 우선하며, DOC-013도 서비스 계정을 건너뛴다. 서비스가 Docker socket에 직접 접근해야 하는 특별한 경우에만 옵션을 true로 켠다. false이면 DOC-029가 현재 그룹을 확인하고 DOC-030이 실제 구성원일 때만 `gpasswd -d`로 제거하며 감사도 같은 기준으로 선언 구성원을 계산한다. check 모드에서는 건너뛴다.
- Docker socket은 `root:{{ socket_group }}` `{{ socket_mode }}`(기본 `root:docker`, `0660`)으로 강제한다. 옵션은 `baseline_docker_engine_socket_group`과 `baseline_docker_engine_socket_mode`다. systemd `docker.socket.d`/`docker.service.d` drop-in(DOC-024~026)이 다음 시작·재시작부터 적용하고, DOC-027/028은 socket이 이미 있으면 현재 socket 소유·모드를 맞춘다.
- 그룹 감사(DOC-031~033)는 실제 `/etc/group` 구성원과 선언 구성원을 비교해 `missing`/`undeclared`를 보고한다(`baseline_docker_engine_audit_group_members: true`).
- `baseline_docker_engine_prune_undeclared_docker_members`는 기본 `false`로 보고만 한다. `true`이면 `docker` 그룹의 미선언 구성원을 `gpasswd -d`로 제거한다(DOC-034, root 보호, check 모드 건너뜀).

### user namespace·rootless 대안

- `baseline_docker_engine_userns_remap`(호스트 고정, 기본 `""`)은 비우면 `userns-remap` 키를 넣지 않는다. 값은 `default` 또는 `user:group` 형식만 허용하며 DOC-023이 검증한다. 적용 전 `dockersvc`/호스트의 subordinate UID/GID(`/etc/subuid`, `/etc/subgid`)와 볼륨 소유권 영향을 확인한다.
- 이 롤은 시스템 `dockerd`만 관리한다. `baseline_docker_engine_rootless: true`는 rootless 배포를 자동 설치하지 않고 DOC-023에서 명시적으로 실패한다. rootless가 필요하면 별도 배포 트랙에서 rootlesskit·`dockerd-rootless-setuptool.sh`·사용자 systemd 서비스와 rootless용 디렉터리 ACL을 구성하고, 이 롤의 시스템 데몬/socket 정책과 분리한다.
- 최소 권한 대안: socket을 넓게 열지 말고 `docker` 그룹을 명시 계정으로 최소화한다. CI/배포 에이전트는 가능하면 rootless 또는 별도 빌드 호스트를 사용한다.

## 3. `daemon.json` 하드닝 기본값

`roles/docker_engine/templates/daemon.json.j2`가 렌더링하고 `molecule/docker/verify.yml`이 `dockerd --validate`로 검사한다.

- `experimental: false`(이전 하드코딩 `true` 대체), `icc: false`, `no-new-privileges: true`, `storage-driver: overlay2`
- `selinux-enabled`: 기본은 RedHat 계열 `true`, Debian 계열 `false`(호스트 옵션으로 조정)
- `userns-remap`, `seccomp-profile`: 빈 값이면 키를 넣지 않는다
- `default-ulimits`: `[{name: nofile, soft: 65535, hard: 65535}]` 형식 목록을 dockerd가 받는 `{name: {Name, Soft, Hard}}` 객체로 렌더링하고 비면 키를 넣지 않는다
- `log-driver: json-file`, `log-opts`의 `max-size`/`max-file`/`labels`, `live-restore`, `userland-proxy`, `iptables`, 로컬 루프백 `metrics-addr` 옵션 유지
- `baseline_docker_engine_daemon_json_extra`는 기본 키와 재귀 병합되고 추가 값이 우선한다(DOC-023이 정책 옵션을 검증)
- 데몬 설정은 새 컨테이너에만 적용되므로 기존 컨테이너는 재생성해야 한다

## 4. 패키지 버전·GPG 지문 정책

- Debian/Ubuntu: DOC-007이 `/etc/apt/keyrings/docker.asc`를 내려받고 DOC-021이 `gpg --batch --show-keys --with-colons`의 `fpr` 목록과 `baseline_docker_engine_gpg_fingerprint`(기본 Docker 공식 공개 지문 `9DC858229FC7DD38854AE2D88D81803C0EBFCD88`)를 대조한다. 일치하지 않거나 비어 있으면 실패한다. check 모드에서는 파일이 아직 없는 새 호스트를 깨지 않도록 건너뛴다.
- RedHat/Rocky: DOC-003-GPG의 `rpm_key`와 DOC-004 저장소의 `gpgcheck: true`/`gpgkey`를 유지한다.
- `baseline_docker_engine_package_version`: 빈 문자열이면 `state: latest` 패치 정책이다. 값이 있으면 `docker-ce`와 `docker-ce-cli`를 배포판 구분자(`apt`는 `=`, `dnf`는 `-`)로 해당 버전에 고정하고 `state: present`로 설치한다. dnf 경로는 고정 버전이 설정된 경우에만 `allow_downgrade: true`로 지정 버전에 수렴하고, 미고정 상태는 다운그레이드하지 않는다. `containerd.io`, buildx/Compose 플러그인, `acl`은 별도 버전 체계를 따르므로 이 값으로 고정하지 않는다. 고정 버전은 배포판·아키텍처마다 다르므로 OpenBao/인벤토리에서 호스트별로 관리한다.

## 5. Docker 감사 대상 경로(`container_config` 감시 키)

감사 규칙 템플릿과 `container_config` 감시 키는 `security` 롤 소유다. 이 롤은 별도 감사 키를 만들지 않고 기존 옵션 `baseline_security_audit_container_config_paths`를 확장하는 방법만 문서화한다. 고정 표 `docs/spec/audit-watch-keys.md`의 `[AUDIT-005]` 계약은 그대로 유지한다.

OpenBao/인벤토리에서 예를 들면 다음과 같이 조정한다(대상 호스트에 실제 존재하는 경로만 넣는다. 없는 경로에 `-w`를 걸면 audit 규칙 적재가 실패할 수 있다).

```yaml
baseline_security_audit_container_config_paths:
  - /etc/docker/
  - /var/lib/docker/
  - /run/docker.sock
  - /etc/containerd/config.toml
```

- `/etc/docker/`는 daemon 설정, `/var/lib/docker/`는 이미지·컨테이너 상태, `/run/docker.sock`은 socket 교체, `/etc/containerd/config.toml`은 containerd 설정 변경을 본다.
- containerd 설정이 `/etc/containerd/` 디렉터리 전체이거나 다른 경로이면 호스트 옵션으로 맞춘다.
- 기본값은 안전하게 `["/etc/docker/"]`를 유지한다. 감사 경로 기본값 확장은 `security` 롤/보안 정책 소유 변경에서 결정한다.

## 6. 이미지 서명·스캔·레지스트리 신뢰 핸드오프

호스트 베이스라인 롤은 컨테이너를 빌드·실행·pull하지 않는다. 다음은 애플리케이션/배포 파이프라인과 레지스트리 계층의 책임이다.

- **이미지 서명/검증**: CI가 이미지를 빌드한 뒤 cosign(또는 notation)으로 서명하고, 배포 전 및 admission 정책에서 서명·신원(OIDC identity/issuer)과 Rekor 투명성 로그를 검증한다. 태그는 불변이 아니므로 digest로 고정한다.
- **이미지 스캔**: 빌드 파이프라인에서 Trivy/Grype 등으로 OS·라이브러리 취약점과 SBOM을 생성하고, 레지스트리 스캔/주기 재스캔 정책과 배포 게이트를 운영한다. 결과는 CI 증적으로 남기고 만료/예외 정책을 기록한다.
- **레지스트리 신뢰**: 사내 레지스트리 TLS 인증서와 접근 자격 증명을 OpenBao/CI secret으로만 관리하고 Git·`daemon.json`에 넣지 않는다. 가능하면 사설 레지스트리 미러와 이미지 서명 검증 admission controller를 사용한다.
- Docker 데몬의 `selinux-enabled`/AppArmor/seccomp/userns는 호스트 런타임 격리이고, 이미지 공급망 보증은 위 파이프라인 통제로 별도 증명한다.
- `community.docker`는 향후 런타임 점검/이미지 정보 수집에 사용할 수 있지만, 이 저장소의 기본 롤은 컨테이너를 실행하지 않는다.

## 7. Raw Provisioning Path 계약

CentOS 6/7 raw 경로(`baseline_raw_path`)에서는 `docker_engine` 롤과 Docker/컨테이너 태스크가 실행되지 않는다. `roles/docker_engine/vars/main.yml`의 `_baseline_docker_engine_supported`가 `not (baseline_raw_path | default(false) | bool)`를 포함하고 모든 롤 태스크가 이 조건으로 보호된다. 이미지 서명·스캔·레지스트리 핸드오프도 raw 호스트에 Docker를 설치하지 않는다.
