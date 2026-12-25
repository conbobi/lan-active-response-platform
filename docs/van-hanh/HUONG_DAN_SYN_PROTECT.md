# Hướng dẫn thử syn_protect (giảm nhẹ SYN flood theo từng IP nguồn)

`syn_protect` là hành động phản ứng chạy **trên máy có Agent (victim)**. Nó:

- Bật `net.ipv4.tcp_syncookies` (lưu lại giá trị cũ để trả về khi gỡ).
- Thêm luật **giới hạn SYN theo TỪNG IP nguồn** trong một table/chain **riêng**
  (`larp_synprotect` với nftables, hoặc chain `LARP_SYNPROT_IN` với iptables).
- Luôn cho IP của Manager đi trước (không bao giờ giới hạn Manager).
- **Tự gỡ sau 10 phút** (TTL mặc định). Nếu Agent khởi động lại trước khi hết giờ,
  bước `recover()` lúc Agent khởi động sẽ dọn nốt khi đã hết hạn.

Nó **không** dùng SYNPROXY, **không** giới hạn tốc độ chung, và **không** đụng tới
table block_ip (`larp_blocklist`). Hai tính năng tách biệt hoàn toàn.

> An toàn: ở chế độ **Bán tự động** (mặc định), `syn_protect` chỉ chạy khi quản
> trị viên **phê duyệt** (hành động nằm trong nhóm cần xác nhận). Hệ thống không
> tự thực thi.

## 0. Chuẩn bị máy lab nhanh

Trên **máy nạn nhân** (Ubuntu 14.04, chạy Agent bằng root), chuẩn bị cho thu dữ liệu và
demo SYN flood chỉ bằng một lệnh — xem `docs/van-hanh/HUONG_DAN_THU_DU_LIEU_SYN.md`:

```
cd ~/lan-active-response-platform && sudo bash vps_up.sh --syn-demo
```

Lệnh này in bảng TÓM TẮT: **cổng demo** (biến `LARP_SYN_DEMO_PORT`, mặc định 80 nếu có
dịch vụ, không thì 5000), **IP đích** (eth1 lab, ví dụ `172.16.212.4`), `tcp_syncookies`
trước/sau, counter `/proc` thiếu, và đường dẫn Python để chạy tay các script `synflood_*`.
Nó cũng bật `LARP_SYN_STATS=1` và thêm **luật chống dội ngược** (chỉ chặn SYN-ACK có cổng
nguồn = cổng demo đi ra ngoài mạng lab — SSH/Tailscale vào máy vẫn bình thường).

Gỡ, trả máy về như cũ (kể cả khi Agent đang tắt): `sudo bash vps_up.sh --syn-demo-down`.

## 1. Bật (từ Dashboard)

1. Khi có sự cố SYN flood (`ddos_syn_flood_ml`, MITRE T1499.001), mở tab
   **Trợ lý ứng phó AI** của sự cố.
2. Chọn đề xuất **syn_protect**, phê duyệt. Manager gửi lệnh `syn_protect` xuống
   Agent kèm: `protect_id`, `manager_ip`, danh sách `sources` (IP tấn công),
   `ttl_seconds` (mặc định 600).
3. Agent áp dụng dưới `firewall_lock`, trả ACK kèm receipt (backend, các IP bị
   giới hạn, thời điểm hết hạn).

## 2. Xem luật đang có (trên máy victim)

nftables:

```
sudo nft list table inet larp_synprotect
```

iptables (nhân cũ, ví dụ Ubuntu 14.04):

```
sudo iptables -L LARP_SYNPROT_IN -v -n --line-numbers
```

Giá trị syncookies hiện tại và trạng thái syn_protect:

```
cat /proc/sys/net/ipv4/tcp_syncookies
cat /var/lib/larp-agent/syn_protect.json      # active, sources, prev_syncookies, expires_at
```

## 3. Gỡ tay khẩn cấp (nếu tự gỡ hỏng)

Ưu tiên gỡ đúng cách (trả lại syncookies theo state đã lưu):

```
cd /path/to/agent
sudo python3 -c "import syn_protect; print(syn_protect.SynProtect().disable())"
```

Nếu cần gỡ thủ công tuyệt đối:

nftables:

```
sudo nft delete table inet larp_synprotect
```

iptables:

```
sudo iptables -D INPUT -j LARP_SYNPROT_IN
sudo iptables -F LARP_SYNPROT_IN
sudo iptables -X LARP_SYNPROT_IN
# (lặp với ip6tables nếu cần)
```

Trả lại `tcp_syncookies` về giá trị trước đó (xem `prev_syncookies` trong file state):

```
sudo sysctl -w net.ipv4.tcp_syncookies=<giá_trị_cũ>
```

Việc xóa table/chain này **không** ảnh hưởng tới các IP đang bị `block_ip` chặn
(nằm ở table `larp_blocklist` khác).

## 4. Kiểm thử chạy khô (không đổi máy)

Toàn bộ logic có bộ kiểm thử dry-run (in ra đúng lệnh sẽ chạy, không đụng tường
lửa/sysctl):

```
cd agent && python3 -m pytest test_syn_protect.py -q
```

Bao gồm: gỡ không đụng block_ip, khôi phục sau khi Agent khởi động lại, bật hai
lần không tạo rule trùng.
