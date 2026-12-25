# Manager dự phòng trên AWS

Tài liệu vận hành cho quản trị viên. Mục tiêu: khi máy chính (LAN) hỏng, một người bấm một lệnh là hệ thống chạy
tiếp trên máy AWS; khi máy chính sống lại thì nó **không tự chạy** và không làm dữ liệu tách đôi.

| | Máy chính (LAN) | Máy AWS (dự phòng) |
|---|---|---|
| PostgreSQL | bản chính, nơi ghi duy nhất | bản sao chỉ đọc, chạy liên tục |
| Manager, Nginx, cloudflared | chạy | đã cài sẵn, **để tắt** |
| Ollama (mô hình cục bộ) | chạy | không có |

Hai máy chỉ nói chuyện với nhau qua Tailscale. Không cổng nào (5432, 80, 443, 8005) mở ra Internet. Manager ở AWS
không bao giờ ghi vào PostgreSQL ở máy chính.

## 1. Tạo máy AWS mới (bạn tự làm trên AWS Console)

Máy cũ (`ip-172-31-32-238`, 13.237.214.161) từng chạy trang web có lỗ hổng bằng quyền root nên **không dùng lại**.

Dung lượng đã kiểm tra ngày 25/12/2026: cơ sở dữ liệu `larpdb` chiếm 1,04 GB (thư mục dữ liệu 1,1 GB, WAL 80 MB).
Bản sao cần khoảng 1,1 GB cộng tối đa 4 GB WAL giữ lại — dưới ngưỡng 10 GB, nên đĩa 20 GB là đủ. Ước tính đĩa trên
máy AWS: hệ điều hành ~2 GB, image Docker ~3 GB, swap 2 GB, cơ sở dữ liệu ~1–5 GB.

1. **EC2 → Launch instance**
   - Name: `larp-standby`
   - AMI: **Debian 13 (trixie)**, kiến trúc **64-bit (x86)**
   - Instance type: **t3.small** (2 vCPU, 2 GB RAM)
   - Key pair: dùng cặp khóa đang có (`key-debian-aws`) hoặc tạo cặp mới
2. **Network settings → Create security group**
   - Chỉ một luật vào: **SSH, TCP 22, Source = My IP**
   - Không thêm luật cho 80, 443, 5432, 8005. Tailscale tự đi ra ngoài, không cần mở cổng vào.
3. **Configure storage**: **20 GiB gp3**, mở **Advanced** → **Encrypted = Yes** (khóa mặc định `aws/ebs` là đủ)
4. **Launch**. Ghi lại Public IPv4.

Kiểm tra và cài đặt (từ máy chính):

```bash
scp -i ~/.ssh/key-debian-aws.pem scripts/standby/aws_bootstrap.sh admin@<IP_MÁY_MỚI>:
ssh -i ~/.ssh/key-debian-aws.pem admin@<IP_MÁY_MỚI> 'bash aws_bootstrap.sh'
```

Script cài Docker + Compose, Tailscale, 2 GB swap, và từ chối chạy nếu thấy dấu vết máy cũ. Sau đó đăng nhập
Tailscale (cần trình duyệt, cùng tài khoản với máy chính):

```bash
ssh -i ~/.ssh/key-debian-aws.pem admin@<IP_MÁY_MỚI> 'sudo tailscale up && tailscale ip -4'
```

Trong trang quản trị Tailscale nên tắt *key expiry* cho hai máy `blackhat-latitude-5411` và `larp-standby`, nếu
không sau 180 ngày bản sao sẽ mất kết nối.

**Lưu ý về mạng Tailscale hiện tại:** các máy lab dùng để tấn công (`kali`, `hacker`, `metasploitable3-ub1404`)
đang nằm chung tailnet với máy chính. PostgreSQL đã được cấu hình chỉ nhận đúng địa chỉ của máy dự phòng
(mục 2), nhưng nên thêm ACL trong Tailscale để chỉ `larp-standby` ↔ máy chính được nói chuyện ở cổng 5432.

### Gỡ Agent cũ rồi mới xóa máy cũ

Làm đúng thứ tự, vì token còn hiệu lực thì máy cũ vẫn đăng nhập lại được:

1. Dừng Agent trên máy cũ:
   `ssh -i ~/.ssh/key-debian-aws.pem admin@13.237.214.161 'sudo systemctl disable --now larp-agent larp-decoy vulnerable-web'`
2. Trên web: **Máy trạm** → chờ `ip-172-31-32-238` chuyển sang mất kết nối → bấm **Dọn dẹp offline**
   (hoặc xóa riêng máy đó).
3. Gỡ token trên máy chính (lệnh không in giá trị token):
   ```bash
   scripts/standby/go_token_agent.sh                    # xem tên các Agent đang có token
   scripts/standby/go_token_agent.sh ip-172-31-32-238   # gỡ; lặp lại với aws-debian-01 nếu cũng là máy cũ
   docker compose up -d manager                         # Manager đọc lại danh sách token
   ```
4. Trong Tailscale: xóa thiết bị `ip-172-31-32-238`.
5. Sau cùng mới **Terminate** máy cũ trên AWS và xóa Security Group cũ của nó.
