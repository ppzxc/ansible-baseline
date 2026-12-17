"""자동화 SSH 접속의 호스트 키 검증 정책."""

from __future__ import annotations

from collections.abc import Mapping

from ansible_collections.ppzxc.baseline.plugins.module_utils.select_run import SelectError

POLICIES = ("known_hosts", "ssh_ca", "bootstrap_unverified")


def host_key_args(
    policy: str | None = None,
    *,
    known_hosts: str = "",
    known_hosts_path: str = "",
    bootstrap_unverified: bool | str = False,
) -> dict[str, object]:
    """SSH `-o` 인자와 임시 known_hosts 파일 작성 여부를 정한다.

    기본은 StrictHostKeyChecking=yes다. known_hosts 내용을 주면 임시 파일을 쓰고,
    없으면 OpenSSH 기본 known_hosts 파일을 쓴다. 부트스트랩 예외는 옵션을 명시해야만 허용한다.
    실패 메시지에는 키나 호스트 세부 값이 아니라 옵션 이름만 담는다.
    """
    selected = (policy or "known_hosts").strip()
    if selected not in POLICIES:
        raise SelectError(
            "baseline_access_security_host_key_verification는 known_hosts, ssh_ca, bootstrap_unverified 중 하나여야 합니다"
        )
    content = known_hosts if isinstance(known_hosts, str) else ""
    allowed = bootstrap_unverified is True or str(bootstrap_unverified).strip().lower() in ("true", "yes", "1", "on")
    if selected == "bootstrap_unverified":
        if not allowed:
            raise SelectError(
                "부트스트랩 호스트 키 미검증은 명시적 예외(baseline_access_security_bootstrap_allow_unverified_host_key=true)가 필요합니다"
            )
        return {
            "policy": selected,
            "args": "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null",
            "unverified": True,
            "write_known_hosts": False,
        }
    if selected == "ssh_ca" and "@cert-authority" not in content:
        raise SelectError(
            "SSH CA 호스트 키 검증에는 known_hosts 항목에 @cert-authority 줄이 필요합니다"
        )
    if content and not known_hosts_path:
        raise SelectError("known_hosts 내용을 쓰려면 known_hosts_path가 필요합니다")
    if known_hosts_path and any(char.isspace() for char in known_hosts_path):
        raise SelectError("known_hosts_path에는 공백을 쓸 수 없습니다")
    args = "-o StrictHostKeyChecking=yes"
    if content:
        args += f" -o UserKnownHostsFile={known_hosts_path}"
    return {
        "policy": selected,
        "args": args,
        "unverified": False,
        "write_known_hosts": bool(content),
    }


def is_unverified(result: Mapping[str, object]) -> bool:
    return bool(result.get("unverified"))
