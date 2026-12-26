# Agent trong LAN nối thẳng tới máy chủ

Cập nhật: 25/12/2026. Kết quả đo từng lần: [NGHIEM_THU_AGENT_LAN.md](NGHIEM_THU_AGENT_LAN.md).

Mặc định **tắt**. Khi tắt, mọi Agent đi qua Cloudflare như trước và không có container nào nghe thêm cổng nào.

## Nó làm gì

```
Agent trong LAN ──wss://<địa chỉ nội bộ>──▶ frontend-lan (Nginx, chỉ TLS) ──▶ manager | manager2      đường NỘI BỘ, ưu tiên
        └────────wss://edr.alwayready.id.vn──▶ Cloudflare ──▶ cloudflared ──▶ frontend (cổng 80) ──▶ như trên   đường CÔNG KHAI, dự phòng
```

- Agent thử đường nội bộ trước ở **mỗi lần nối**, hạn 3 giây cho cả bắt tay TLS lẫn nâng cấp WebSocket. Không được thì
  nối đường công khai ngay trong lượt đó.
- Đang ở đường công khai, Agent hỏi `/health` qua đường nội bộ 60 giây một lần. Được hai lần liên tiếp thì chuyển về, vào
  lúc không có lệnh nào đang chờ biên nhận. Đo thật: 62 đến 131 giây sau khi cổng mở lại.
- Đường nội bộ bắt buộc `wss://` và Agent luôn kiểm tra chứng chỉ bằng chứng chỉ gốc nội bộ. Không có tùy chọn tắt kiểm tra.
  Thiếu tệp chứng chỉ gốc, chứng chỉ sai, hết hạn hay sai địa chỉ: Agent không dùng đường nội bộ, ghi đúng lý do vào log
  và đi đường công khai.
- Đường nội bộ vẫn qua Nginx và cùng nhóm `manager_pool`, nên ở chế độ chia tải Agent vẫn được chia cho `manager` và
  `manager2`.
- Máy AWS dự phòng không có cổng nội bộ. Khi AWS là máy chính, Manager ở laptop bị cổng gác giữ, cổng nội bộ không nâng
  cấp được WebSocket và Agent tự rơi về đường công khai (tức về AWS). Trường hợp này mới kiểm bằng test đơn vị.

## Vì sao cổng nội bộ là một container riêng

Cổng TLS chạy trong container `frontend-lan` (cùng image với `frontend`, chỉ nghe 443), không phải một cổng thêm vào
Nginx chính. Hai lý do:

- **Bật, tắt không làm gián đoạn web.** Đo thật qua bốn lượt tắt và bốn lượt bật: cổng 80 trả 200 ở mọi lần hỏi.
- **Lỗi của cổng nội bộ không kéo sập web.** Docker không khởi động được container có cổng công bố trên một địa chỉ chưa
  tồn tại, ví dụ giao diện `vmnet8` lên sau Docker lúc bật máy. Khi đó chỉ `frontend-lan` không chạy và Agent tự đi
  Cloudflare; web, tunnel và Nginx chính không bị ảnh hưởng. Sửa bằng `docker compose up -d --no-build --no-deps frontend-lan`.

## Địa chỉ nội bộ đang dùng trong lab

Laptop **không có giao diện nào thuộc 172.16.212.0/24**: mạng lab `vmnet1` là host-only và VMware đang đặt
`VIRTUAL_ADAPTER no` cho nó. Mạng duy nhất laptop và máy nạn nhân cùng có là `vmnet8` (192.168.0.0/24), nên địa chỉ nội
bộ đang dùng là **`192.168.0.1`**, cổng **443**.

`scripts/lan_tls/tao_chung_chi.sh` và `scripts/lan_tls.sh bat` vẫn tự tìm địa chỉ 172.16.212.x trước; chỉ khi không có
mới cần `--dia-chi`. Muốn chuyển sang 172.16.212.0/24 thì người có quyền root thêm card ảo cho `vmnet1`
(`sudo vmware-netcfg`, bật "Connect a host virtual adapter to this network" cho vmnet1), rồi làm theo mục "Đổi địa chỉ".

## Bật trên máy chủ

```bash
scripts/lan_tls/tao_chung_chi.sh --dia-chi 192.168.0.1     # một lần; in ngày hết hạn và dấu vân tay, không in khóa
scripts/lan_tls.sh bat                                      # hỏi CO; thêm --co để xác nhận trước
scripts/lan_tls.sh trang-thai
```

`bat` kiểm tra máy là bản chính, chứng chỉ hợp lệ và `nginx -t` đạt rồi mới đổi. Nó ghi vào `.env`:

| Khóa | Ý nghĩa |
|---|---|
| `COMPOSE_FILE` | thêm `docker-compose.lan.yml` (giữ nguyên `docker-compose.ha.yml` nếu đang chia tải) |
| `LAN_TLS_ADDR`, `LAN_TLS_PORT` | địa chỉ và cổng công bố; cổng 443, đang bị dùng thì 8443 |
| `LAN_TLS_MODE` | `single` hoặc `ha`: tệp cấu hình của `frontend-lan`, đi theo chế độ chia tải |
| `LARP_PROTECTED_CIDRS` | thêm `<địa chỉ>/32`: Manager từ chối lệnh chặn địa chỉ nội bộ của máy chủ |
| `LARP_PROTECTED_HOSTS` | tên miền công khai: Manager từ chối lệnh chặn các địa chỉ tên đó phân giải ra |

`bat` chỉ tạo container `frontend-lan`. Lần bật đầu tiên các Manager còn phải được tạo lại để nhận hai khóa bảo vệ và mã
ghi đường đi; `bat` tự làm việc đó (web và Agent gián đoạn khoảng nửa phút), **trừ khi không hỏi được máy AWS**.

### Khi không hỏi được máy AWS

(Mục này chỉ đúng khi cờ `ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE` tắt; bật cờ đó thì Manager tự chạy và `bat` tạo lại
Manager như thường. Xem [MANAGER_DU_PHONG.md](MANAGER_DU_PHONG.md), mục 5.)

Manager nào khởi động lại lúc không hỏi được máy AWS sẽ bị cổng gác vai trò giữ, và hệ thống ngừng. Vì vậy `bat` không
tạo lại Manager trong trường hợp đó, chỉ in cảnh báo. Cổng nội bộ vẫn dùng được, nhưng cho tới khi Manager được tạo lại:

- Manager chưa từ chối lệnh chặn địa chỉ nội bộ của máy chủ (phía Agent vẫn từ chối);
- Manager chưa ghi Agent đi đường nào (`trang-thai` và API hiện "chưa ghi đường").

Khi máy AWS hỏi được, chạy lại `scripts/lan_tls.sh bat --co`. `scripts/chia_tai.sh bat|tat` cũng dừng trước khi đổi gì nếu
cổng gác sẽ giữ Manager.

Trên máy chính hiện nay (từ 11:05 ngày 26/12/2026) các Manager đã được tạo lại: hai điểm trên không còn, Manager từ chối
chặn địa chỉ của chính nó và ghi đúng đường đi của Agent.

## Bật trên Agent

Chép **một** tệp công khai từ máy chủ sang máy được bảo vệ: `.larp_lan_tls/ca/ca.crt` → `/etc/larp-agent/lan_ca.crt`.
Thêm hai dòng vào `/etc/larp-agent/network.env` (quyền 600) rồi khởi động lại dịch vụ Agent:

```
LAN_MANAGER_URL=wss://192.168.0.1/ws/agent
LARP_LAN_CA_FILE=/etc/larp-agent/lan_ca.crt
```

Token không đổi, Agent không đăng ký lại. `MANAGER_URL` giữ nguyên là đường công khai.

## Tắt

```bash
scripts/lan_tls.sh tat          # máy chủ: gỡ container frontend-lan; Agent tự rơi về Cloudflare
```

`tat` chỉ gỡ đúng một container (nó không có volume dữ liệu nào) và không đụng Nginx chính hay Manager. Đo thật: Agent mất
đường nội bộ khoảng 10 giây sau khi cổng đóng, rồi nối lại qua Cloudflare sau 5,5 đến 6,6 giây.

Phía Agent: bỏ hai dòng `LAN_MANAGER_URL`, `LARP_LAN_CA_FILE` khỏi `network.env` rồi khởi động lại. Không bỏ cũng không
sao: cổng đóng thì Agent ghi một dòng lý do và đi đường công khai, 60 giây thử lại một lần.

`tat` không xóa `LARP_PROTECTED_CIDRS` và `LARP_PROTECTED_HOSTS`: giữ danh sách bảo vệ thì an toàn hơn.

## Xem Agent đang đi đường nào

| Cách | Ghi chú |
|---|---|
| `scripts/lan_tls.sh trang-thai` hoặc `scripts/chia_tai.sh trang-thai` | in từng Agent kèm đường và Manager đang giữ |
| `GET /api/v1/system/topology` | mỗi Agent có `path` (`lan`, `public`, `other`) và `path_label` |
| Log Agent | dòng `[PATH] đổi đường: <cũ> → <mới> (lý do: …)` mỗi lần đổi |

Manager ghi đường theo header `X-LARP-Path` do `frontend-lan` gắn, không tin lời Agent tự khai; Nginx cổng 80 xóa header
này nếu phía ngoài gửi vào. Trang "Máy chủ và dự phòng" chưa hiện cột này.

## Chứng chỉ

| Tệp (trong `.larp_lan_tls/`, ngoài git) | Dùng ở đâu |
|---|---|
| `ca/ca.key`, `ca/ca.crt` | chứng chỉ gốc nội bộ, hạn 10 năm; khóa không rời máy chủ và không vào container nào |
| `nginx/server.key`, `nginx/server.crt` | chứng chỉ máy chủ, hạn 2 năm, ghi đúng địa chỉ nội bộ; chỉ thư mục này được gắn vào `frontend-lan` |

Xem hạn: `scripts/lan_tls/tao_chung_chi.sh --xem`. Chứng chỉ phải cấp lại bằng tay; không có gì tự gia hạn.

**Chứng chỉ máy chủ hết hạn** (Agent không phải làm gì):

```bash
scripts/lan_tls/tao_chung_chi.sh --cap-lai-may-chu
docker compose exec frontend-lan nginx -s reload
```

**Đổi địa chỉ:** `scripts/lan_tls.sh tat`, `scripts/lan_tls/tao_chung_chi.sh --cap-lai-may-chu --dia-chi <mới>`,
`scripts/lan_tls.sh bat --dia-chi <mới>`, rồi sửa `LAN_MANAGER_URL` trên từng Agent.

**Chứng chỉ gốc hết hạn hoặc lộ khóa:** `scripts/lan_tls/tao_chung_chi.sh --lam-lai-tat-ca`, nạp lại `frontend-lan`, rồi
chép `ca.crt` mới sang mọi Agent. Trong lúc chưa chép, Agent từ chối đường nội bộ và đi đường công khai.

**Mở web qua địa chỉ nội bộ** (`https://192.168.0.1`): trình duyệt phải tin chứng chỉ gốc `ca.crt`, nếu không sẽ báo
chứng chỉ không tin cậy. Đăng nhập, cookie và WebSocket của bảng điều khiển đã thử bằng `curl` có kiểm chứng chỉ, chưa thử
bằng trình duyệt thật.

## Không chặn nhầm đường về Manager

Agent bảo vệ **cả hai đường cùng lúc**, bất kể đang đi đường nào: địa chỉ nội bộ của máy chủ và mọi địa chỉ tên miền
công khai phân giải ra. Áp dụng cho chặn IP, cô lập máy, bảo vệ SYN và dịch vụ tự hoàn tác tường lửa. Dịch vụ hoàn tác
giữ đường về Manager theo cổng, nên đường nội bộ phải dùng cùng cổng với đường công khai (443); khác cổng thì Agent từ
chối cấu hình.

Phía Manager, `manager_protected()` từ chối lệnh chặn địa chỉ trong `LARP_PROTECTED_CIDRS` và địa chỉ của các tên trong
`LARP_PROTECTED_HOSTS`. Phần đặt và gỡ luật tường lửa không bị sửa.

Thử lại bằng lệnh thật (cả ba lệnh phải bị từ chối):
`LARP_USER=… LARP_PASS=… scripts/lan_tls/thu_chan_duong_ve.py --noi-bo 192.168.0.1`.

## Quay lui Agent

Bản sao lưu trên máy nạn nhân lab: `/root/larp-agent-backup-truoc-agent-lan/` (mã Agent, `/etc/larp-agent`, tệp dịch vụ
upstart, mã băm từng tệp). Quay lui bằng một lệnh, chạy bằng root trên máy đó:

```bash
sh /root/larp-agent-backup-truoc-agent-lan/quay_lui.sh
```

Script dừng Agent, trả mã và `network.env` về bản đã sao lưu, xóa `manager_path.py` và `lan_ca.crt`, khởi động lại rồi
so mã băm. Token giữ nguyên.

Chỉ muốn tắt đường nội bộ mà giữ mã mới: `sh /root/larp-agent-moi/tat_lan.sh tat`; bật lại:
`sh /root/larp-agent-moi/tat_lan.sh bat wss://192.168.0.1/ws/agent`.

## Khi mất Internet

Đường nội bộ không cần Internet: Agent vẫn nối, telemetry, phát hiện và chặn IP vẫn chạy; web vẫn mở được ở
`https://<địa chỉ nội bộ>`. Những thứ ngừng: trang công khai và tunnel, Telegram, tra cứu CVE và trợ lý CVE (mô hình
đám mây), sao chép sang AWS (WAL được giữ lại tới `max_slot_wal_keep_size`).

Bài thử này cần người tự ngắt Internet của laptop, rồi chạy:

```bash
LARP_USER=<tài khoản> LARP_PASS=<mật khẩu> scripts/lan_tls/thu_mat_internet.sh
```

## Ghi chú cho lab VMware

Mỗi lần Docker tạo một container trên mạng kiểu bridge ở laptop (kể cả container tạm của `docker run`), lưu lượng của máy
ảo qua `vmnet8` đứt khoảng 4 giây. Container dùng mạng của máy (`--network host`), không mạng, và `docker compose exec`
không gây ra hiện tượng này. Vài lần liên tiếp đủ làm Agent quá 30 giây không nhận được biên nhận heartbeat, tự thoát và
được khởi động lại. Đây là nguyên nhân các lần Agent "tự nối lại không rõ lý do" trong những đợt nghiệm thu trước.

Các script hỏi máy AWS bằng một container tạm. Khi đang đo trong lab, đặt `PEER_DOCKER_NET=host` trước lệnh để container
đó dùng mạng của máy, ví dụ `PEER_DOCKER_NET=host scripts/lan_tls.sh trang-thai`. Mặc định chưa đổi vì các script chuyển
máy dùng chung hàm này và chưa thử lại được khi máy AWS đang tắt.

## Giới hạn

- Chứng chỉ cấp lại bằng tay khi hết hạn.
- Chưa có xác thực hai chiều (mTLS): máy chủ nhận Agent bằng token như trước, chứng chỉ chỉ để Agent nhận đúng máy chủ.
- Mất Internet thì Telegram, tra cứu CVE và sao chép sang AWS ngừng.
- Trang "Máy chủ và dự phòng" chưa hiện đường đi của Agent.
- Cổng nội bộ gắn vào một địa chỉ cụ thể. Nếu giao diện mang địa chỉ đó chưa lên lúc Docker khởi động, `frontend-lan`
  không chạy cho tới khi có người chạy `docker compose up -d --no-build --no-deps frontend-lan`; trong lúc đó Agent đi
  Cloudflare. Chưa thử bằng khởi động lại máy thật.
- Cấu hình một Manager của `frontend-lan` (`single.conf`) mới qua `nginx -t`, chưa chạy thật.
