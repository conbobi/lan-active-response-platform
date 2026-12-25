# cloudflared kèm cổng gác: tunnel chỉ mở khi Manager của máy này đang thật sự chạy (xem entrypoint.sh).
# Image gốc của Cloudflare không có shell, nên chép riêng tệp chạy sang một image nhỏ có sh.
FROM cloudflare/cloudflared:latest AS cf
FROM alpine:3.20
COPY --from=cf /usr/local/bin/cloudflared /usr/local/bin/cloudflared
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh
USER 65532:65532
ENTRYPOINT ["/entrypoint.sh"]
