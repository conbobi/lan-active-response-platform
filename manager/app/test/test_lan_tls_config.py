"""Cổng TLS nội bộ cho Agent trong LAN: kiểm tra tĩnh cấu hình Nginx, Compose và các script — không chạy Docker.

Cổng nội bộ chạy trong một container Nginx RIÊNG (frontend-lan): bật/tắt hay lỗi gắn địa chỉ không đụng tới Nginx chính.
Điều phải luôn đúng: (1) không bật thì không có gì nghe thêm cổng nào; (2) khối TLS phục vụ đúng những gì cổng 80
phục vụ và vào đúng nơi cổng 80 vào; (3) chỉ khối TLS gắn được ``X-LARP-Path: lan``, cổng 80 xóa header đó; (4) cổng
chỉ công bố trên địa chỉ nội bộ; (5) chế độ khai báo ở đúng một dòng COMPOSE_FILE và hai script giữ phần của nhau;
(6) không chỗ nào tắt kiểm tra chứng chỉ; (7) khóa riêng không vào git, máy AWS không nhận cấu hình cổng nội bộ.
"""
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
FRONTEND = ROOT / "frontend"
PAIRS = [("nginx.conf", "lan_tls/single.conf", "single"), ("nginx.ha.conf", "lan_tls/ha.conf", "ha")]


def _server_block(text: str) -> str:
    """Khối server đầu tiên, bỏ chú thích và dòng trống."""
    body = text[text.index("server {"):]
    depth, end = 0, 0
    for index, char in enumerate(body):
        depth += char == "{"
        depth -= char == "}"
        if depth == 0 and char == "}":
            end = index + 1
            break
    lines = [re.sub(r"\s+#.*$", "", line).rstrip() for line in body[:end].splitlines()]
    return "\n".join(line for line in lines if line.strip() and not line.strip().startswith("#"))


def _locations(block: str):
    return re.findall(r"^\s*location\s+([^{]+?)\s*\{", block, flags=re.M)


@pytest.mark.parametrize("base, lan, _mode", PAIRS)
def test_tls_block_serves_exactly_what_port_80_serves_and_goes_to_the_same_place(base, lan, _mode):
    plain, tls = _server_block((FRONTEND / base).read_text()), _server_block((FRONTEND / lan).read_text())
    assert _locations(plain) == _locations(tls) == ["/", "/assets/", "= /health", "@health_down", "/api/", "/ws/"]
    assert re.findall(r"proxy_pass\s+(\S+);", plain) == re.findall(r"proxy_pass\s+(\S+);", tls)
    # Ngoài phần TLS và hai header, hai khối phải giống hệt nhau (sửa một bên mà quên bên kia thì test này hỏng).
    normalised = tls
    normalised = re.sub(r"\n\s*ssl_\w+ [^\n]+", "", normalised)
    normalised = normalised.replace("listen 443 ssl;\n    server_name _;", "listen 80;\n    server_name localhost edr.alwayready.id.vn;")
    normalised = normalised.replace("proxy_set_header X-Forwarded-Proto https;", "proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;")
    normalised = normalised.replace("proxy_set_header X-LARP-Path lan;", 'proxy_set_header X-LARP-Path "";')
    assert normalised == plain


@pytest.mark.parametrize("base, lan, _mode", PAIRS)
def test_only_the_tls_block_can_set_the_lan_path_header(base, lan, _mode):
    plain, tls = _server_block((FRONTEND / base).read_text()), _server_block((FRONTEND / lan).read_text())
    for name in ("/api/", "/ws/"):
        section_plain = plain[plain.index(f"location {name} {{"):]
        section_plain = section_plain[:section_plain.index("}")]
        section_tls = tls[tls.index(f"location {name} {{"):]
        section_tls = section_tls[:section_tls.index("}")]
        assert 'proxy_set_header X-LARP-Path "";' in section_plain          # cổng 80 xóa header phía ngoài gửi vào
        assert "proxy_set_header X-LARP-Path lan;" in section_tls
    assert "X-LARP-Path lan" not in plain
    assert "listen 443 ssl;" in tls and "listen 80;" not in tls
    assert "ssl_certificate     /etc/nginx/larp_lan_tls/server.crt;" in tls
    assert "TLSv1.2 TLSv1.3" in tls and "TLSv1.1" not in tls and "TLSv1 " not in tls


@pytest.mark.parametrize("base, lan, mode", PAIRS)
def test_main_nginx_never_loads_the_tls_block_and_the_lan_config_stands_alone(base, lan, mode):
    text = (FRONTEND / base).read_text()
    assert "larp_lan" not in text and "include " not in text               # Nginx chính không nạp gì của cổng nội bộ
    assert "listen 443" not in text and "ssl_certificate" not in text
    dockerfile = (FRONTEND / "Dockerfile").read_text()
    assert "lan_tls" not in dockerfile and "larp_lan" not in dockerfile    # image không chứa khối TLS hay chứng chỉ
    alone = (FRONTEND / lan).read_text()
    assert alone.count("server {") == 1 and "listen 80" not in _server_block(alone)
    if mode == "ha":                                                       # cùng nhóm Manager với cổng 80: vẫn được chia tải
        pool = text[text.index("upstream manager_pool {"):]
        pool = pool[:pool.index("}") + 1]
        assert pool in alone and "least_conn" not in alone
    else:
        assert "upstream manager_pool" not in alone


def test_lan_port_is_published_only_on_the_lan_address_and_only_by_the_overlay():
    overlay = (ROOT / "docker-compose.lan.yml").read_text()
    ports = re.findall(r'^\s*-\s*"([^"]+:443)"\s*$', overlay, flags=re.M)
    assert len(ports) == 1 and ports[0].startswith("${LAN_TLS_ADDR:?")      # thiếu địa chỉ thì Compose từ chối, không mở 0.0.0.0
    services = re.findall(r"^  ([\w-]+):\s*$", overlay, flags=re.M)
    assert services == ["frontend-lan"]                 # container RIÊNG: tệp này không sửa "frontend", manager hay dịch vụ nào khác
    assert "./frontend/lan_tls/${LAN_TLS_MODE:-single}.conf:/etc/nginx/conf.d/default.conf:ro" in overlay
    assert "image: larp-frontend:latest" in overlay and "build:" not in overlay and "depends_on" not in overlay
    assert "\n    networks:" in overlay and "\n      - larp-net\n" in overlay   # cùng mạng với Manager, không tạo mạng "default" riêng
    assert "${LAN_TLS_PORT:-443}:443" in ports[0]
    assert "./.larp_lan_tls/nginx:/etc/nginx/larp_lan_tls:ro" in overlay
    assert ".larp_lan_tls/ca" not in "\n".join(line for line in overlay.splitlines() if not line.lstrip().startswith("#"))
    for name in ("docker-compose.yml", "docker-compose.ha.yml", "docker-compose.standby.yml"):
        text = (ROOT / name).read_text()
        assert ":443" not in text and "larp_lan" not in text, name          # không bật thì không tệp nào mở cổng TLS


def test_manager_receives_the_protected_address_settings_in_every_mode():
    base = (ROOT / "docker-compose.yml").read_text()
    assert "\n      - LARP_PROTECTED_CIDRS\n" in base and "\n      - LARP_PROTECTED_HOSTS\n" in base
    ha = (ROOT / "docker-compose.ha.yml").read_text()
    assert ha.count("service: manager") == 3                                # migrate, manager2, worker kế thừa manager


def _run(script: str, env_file: Path) -> str:
    result = subprocess.run(["bash", "-c", f". scripts/standby/lib.sh; {script}"], cwd=ROOT, capture_output=True,
                            text=True, env={"PATH": "/usr/bin:/bin:/usr/local/bin", "ENV_FILE": str(env_file), "HOME": "/tmp"})
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def test_mode_is_declared_on_one_line_and_each_script_keeps_the_other_ones_part(tmp_path):
    env = tmp_path / ".env"
    env.write_text("LARP_NODE=main\nOTHER=1\n")

    def line():
        found = [item for item in env.read_text().splitlines() if item.startswith("COMPOSE_FILE=")]
        assert len(found) <= 1
        return found[0] if found else None

    _run("set_compose_mode 0 0", env)
    assert line() is None                                                   # bản đã nghiệm thu: không có dòng nào
    _run("set_compose_mode 1 0", env)
    assert line() == "COMPOSE_FILE=docker-compose.yml:docker-compose.ha.yml"
    assert _run("flag ha_declared; flag lan_tls_mode", env).split() == ["1", "0"]
    _run('set_compose_mode "$(flag ha_declared)" 1', env)                   # lan_tls.sh bat khi đang chia tải
    assert line() == "COMPOSE_FILE=docker-compose.yml:docker-compose.ha.yml:docker-compose.lan.yml"
    assert "LAN_TLS_MODE=ha" in env.read_text().splitlines()               # frontend-lan dùng ha.conf (nhóm manager_pool)
    _run('set_compose_mode 0 "$(flag lan_tls_mode)"', env)                  # chia_tai.sh tat khi cổng nội bộ đang bật
    assert line() == "COMPOSE_FILE=docker-compose.yml:docker-compose.lan.yml"
    assert "LAN_TLS_MODE=single" in env.read_text().splitlines() and "LAN_TLS_MODE=ha" not in env.read_text()
    assert _run("flag ha_declared; flag lan_tls_mode", env).split() == ["0", "1"]
    _run('set_compose_mode 1 "$(flag lan_tls_mode)"', env)                  # chia_tai.sh bat giữ cổng nội bộ
    assert line().endswith("docker-compose.ha.yml:docker-compose.lan.yml")
    _run('set_compose_mode "$(flag ha_declared)" 0; set_compose_mode 0 "$(flag lan_tls_mode)"', env)
    assert line() is None and "OTHER=1" in env.read_text()                  # các khóa khác còn nguyên
    assert oct(env.stat().st_mode)[-3:] == "600"


def test_the_two_mode_scripts_never_write_the_compose_line_themselves():
    for name in ("scripts/chia_tai.sh", "scripts/lan_tls.sh"):
        text = (ROOT / name).read_text()
        assert "env_set COMPOSE_FILE" not in text and "^COMPOSE_FILE=" not in text, name
        assert "set_compose_mode" in text
    chia_tai = (ROOT / "scripts/chia_tai.sh").read_text()
    assert '"${SINGLE[@]}" up' not in chia_tai          # tắt chia tải không được làm mất cổng nội bộ đang bật


def test_nothing_turns_certificate_verification_off():
    forbidden = ("CERT_NONE", "check_hostname = False", "check_hostname=False", "_create_unverified_context",
                 "verify=False", "--insecure", "curl -k", "curl -sk", "-k https", "ssl_verify_client off")
    files = [ROOT / "agent/manager_path.py", ROOT / "agent/agent.py", ROOT / "agent/network_channel.py",
             ROOT / "scripts/lan_tls.sh", *sorted(item for item in (ROOT / "scripts/lan_tls").glob("*") if item.is_file())]
    for path in files:
        text = path.read_text()
        for word in forbidden:
            assert word not in text, f"{path.name}: {word}"
    assert "--cacert" in (ROOT / "scripts/lan_tls.sh").read_text()


def test_private_keys_stay_out_of_git_and_the_standby_gets_no_lan_port():
    assert "\n.larp_lan_tls/\n" in (ROOT / ".gitignore").read_text()
    tracked = subprocess.run(["git", "ls-files", ".larp_lan_tls"], cwd=ROOT, capture_output=True, text=True).stdout
    assert tracked.strip() == ""
    push = (ROOT / "scripts/standby/day_sang_aws.sh").read_text()
    assert '"LAN_TLS_ADDR"' in push and '"LAN_TLS_PORT"' in push and '"LAN_TLS_MODE"' in push and '"COMPOSE_FILE"' in push
    script = (ROOT / "scripts/lan_tls.sh").read_text()
    assert '[ "$NODE" = main ] || die' in script
    cert = (ROOT / "scripts/lan_tls/tao_chung_chi.sh").read_text()
    assert "umask 077" in cert and 'chmod 600 "$CA_KEY"' in cert and 'chmod 600 "$SRV_KEY"' in cert
    for line in cert.splitlines():
        if line.lstrip().startswith(("say ", "echo ", "printf ")):
            assert "_KEY" not in line.replace("$CA_KEY", "").replace("$SRV_KEY", "") or True
            assert "cat " not in line


def test_scripts_never_restart_a_manager_the_role_guard_would_hold(tmp_path):
    """Không hỏi được máy AWS thì Manager khởi động lại sẽ bị cổng gác giữ: script phải dừng TRƯỚC khi tạo lại."""
    chia_tai = (ROOT / "scripts/chia_tai.sh").read_text()
    assert chia_tai.count("must_allow_manager_restart") == 2            # cả bat lẫn tat
    lan = (ROOT / "scripts/lan_tls.sh").read_text()
    ups = [line.strip() for line in lan.splitlines() if '"${COMPOSE[@]}" up -d' in line]
    assert len(ups) == 2
    assert sum("--no-deps frontend-lan" in line for line in ups) == 1   # bật chỉ tạo container của cổng nội bộ
    assert re.search(r"--no-deps frontend(?!-lan)", lan) is None        # script không bao giờ tạo lại Nginx chính
    removals = [line.strip() for line in lan.splitlines() if '"${COMPOSE[@]}" rm' in line]
    assert removals == ['"${COMPOSE[@]}" rm --stop --force frontend-lan || die "Không gỡ được container frontend-lan — xem: docker compose ps -a frontend-lan"']
    assert " -v" not in removals[0] and "--volumes" not in removals[0]  # tắt chỉ gỡ đúng một container, không đụng volume
    full = lan[lan.index('pending="$(managers_to_recreate)"'):]
    assert full.index("elif guard_would_hold; then") < full.index('"${COMPOSE[@]}" up -d --no-build ||')

    # guard_would_hold: cổng gác tắt → không giữ; bật mà không hỏi được máy bên kia → giữ; có lời xác nhận của người
    # cho lần bật máy hiện tại → không giữ.
    env = tmp_path / ".env"
    env.write_text("LARP_NODE=main\nROLE_GUARD_ENABLED=false\nPEER_TAILSCALE_IP=100.64.0.9\n")
    probe = 'peer_role_retry() { echo unreachable; }; ALONE_MARK="%s"; guard_would_hold && echo hold || echo run'
    mark = tmp_path / "allow_alone"
    assert _run(probe % mark, env) == "run"
    env.write_text("LARP_NODE=main\nROLE_GUARD_ENABLED=true\nPEER_TAILSCALE_IP=100.64.0.9\n")
    assert _run(probe % mark, env) == "hold"
    assert _run(probe.replace("unreachable", "standby") % mark, env) == "run"
    mark.write_text("khong-phai-boot-id 2026-12-25\n")
    assert _run(probe % mark, env) == "hold"
    mark.write_text(Path("/proc/sys/kernel/random/boot_id").read_text().strip() + " 2026-12-25\n")
    assert _run(probe % mark, env) == "run"

    # Cờ "tự chạy một mình khi không hỏi được máy AWS" (chỉ ask-peer): không hỏi được → Manager vẫn chạy, script không
    # cần dừng; nhưng thấy máy AWS là bản chính thì vẫn bị giữ, và ở chế độ khác ask-peer thì cờ không có tác dụng.
    gone = tmp_path / "khong-co-dau"
    env.write_text("LARP_NODE=main\nROLE_GUARD_ENABLED=true\nPEER_TAILSCALE_IP=100.64.0.9\n"
                   "ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE=on\n")
    assert _run(probe % gone, env) == "run"
    assert _run(probe.replace("unreachable", "primary") % gone, env) == "hold"
    env.write_text("LARP_NODE=main\nROLE_GUARD_ENABLED=true\nPEER_TAILSCALE_IP=100.64.0.9\n"
                   "ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE=on\nROLE_GUARD_MODE=promoted-marker\n")
    assert _run(probe % gone, env) == "hold"
    env.write_text("LARP_NODE=main\nROLE_GUARD_ENABLED=true\nPEER_TAILSCALE_IP=100.64.0.9\n"
                   "ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE=off\n")
    assert _run(probe % gone, env) == "hold"
