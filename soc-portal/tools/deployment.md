# Triển khai, Vận hành & Khôi phục SOC Portal (Wave 5 · Bản 1 Chỉ đọc)

Tài liệu này mô tả cách đóng gói lặp lại, triển khai tách biệt qua VPN nội bộ (không mở public, không dùng `emptyDir` để chép tay bản build), cấu hình reverse proxy TLS cùng hostname với DFIR-IRIS, vòng đời khóa service giữa BFF và listener, cùng quy trình khôi phục và rollback.

---

## 1. Kiến trúc tách biệt & ranh giới không mở public

```text
Trình duyệt SOC Analyst (chỉ qua VPN nội bộ)
  ├── https://<shared-host>:<iris-port>/login   --> DFIR-IRIS (cấp cookie `session`, Secure + HttpOnly + SameSite=Lax)
  └── https://<shared-host>:<portal-port>/...   --> Reverse Proxy TLS (portal-nginx.conf.example, allow VPN CIDR only)
                                                       └── HTTP nội bộ --> portal-next (Next standalone `node server.js`)
                                                                             └── HTTP/HTTPS nội bộ + Bearer file --> portal-listener (FastAPI, 1 worker, capacity=8)
                                                                                                                       ├── IRIS `/user/whoami`, `/case/meta`, `/case/notes/*` (chỉ cookie người dùng)
                                                                                                                       ├── `PORTAL_MEMBERSHIP_DIR` (mount read-only, TTL < 60s)
                                                                                                                       └── ClickHouse (`portal_reader` chỉ SELECT view; `portal_audit` SELECT/INSERT `soc_state.portal_access`)
```

Nguyên tắc cố định:

- **Không mở public:** Không tạo Ingress công khai hay LoadBalancer mở Internet. Reverse proxy chỉ bind/cho phép dải VPN nội bộ; `portal-next` và `portal-listener` chỉ lắng nghe trên mạng riêng hoặc loopback.
- **Không tự cấp quyền:** Không gán tự động customer hay nhóm trong IRIS; không truyền khóa quản trị IRIS hay tài khoản ghi ClickHouse cho listener hoặc BFF.
- **Không dùng `emptyDir` chép tay bản build:** Cả `web/` và `listener/` được tạo lặp lại từ cùng git revision thành artifact bất biến (chạy trực tiếp từ thư mục/tarball chỉ đọc hoặc đóng thành container image).

---

## 2. Đóng gói lặp lại từ repo

### 2.1 Tạo cả hai artifact (`web/` và `listener/`)

Yêu cầu: Node.js `>= 24` với `soc-portal/node_modules` đã cài sẵn (`pnpm install --frozen-lockfile`, `ignore-scripts=true`) trên **đúng hệ điều hành và kiến trúc CPU đích** (vì gói native như `sharp` trong `node_modules` phụ thuộc OS/arch), Python `>= 3.11` cho runtime listener (đóng gói chạy được từ Python `>= 3.9` có `pydantic`, `httpx`, `PyYAML`).

```sh
python3 -B soc-portal/tools/pack.py --out /path/to/portal-release --tar
```

Tuỳ chọn: `--target web`, `--target listener`, `--skip-build` (dùng lại `.next/standalone` đã build), `--verify-only` (kiểm tra lại artifact có sẵn).

Lệnh trên thực hiện theo thứ tự:

1. **Làm sạch môi trường build (`sanitized_build_env`):** Gỡ mọi biến `PORTAL_*`, `IRIS_*`, `CH_*`, `CLICKHOUSE_*`, `POSTGRES_*`, `REDPANDA_*`, `KAFKA_*`, `AWS_*`, `S3_*`, `LLM_*` để tránh rò rỉ cờ `PORTAL_MOCK=1`, `PORTAL_LAB_READONLY=1` hoặc đường dẫn/giá trị bí mật vào bản build.
2. **Artifact Web (`<out>/web/`):**
   - Chạy `node tools/generate.mjs` và `PORTAL_STANDALONE=1 next build --webpack` (`next.config.mjs` chỉ bật `output: 'standalone'` và `outputFileTracingRoot` khi `PORTAL_STANDALONE=1`).
   - Sao chép `.next/standalone/` và `.next/static/` vào `<out>/web/` (và `public/` nếu tồn tại), loại bỏ `.map`, kiểm tra mọi symlink nằm trong gốc artifact.
   - Chạy `node tools/check-build.mjs --standalone <out>/web`: chặn `.map`, dev/mock markers, gói dev (`msw`, `vitest`, `playwright`, `typescript`, `prettier`, `ajv`…), tệp `.env*`, `secrets.yaml`, `site.env`, khóa riêng/PEM.
   - **Giữ nguyên luồng dev/test `next start`:** Lệnh `pnpm build` không đặt `PORTAL_STANDALONE=1`, nên `node_modules/.bin/next start` và các bài kiểm thử hiện có chạy bình thường không cảnh báo.
3. **Artifact Listener (`<out>/listener/`):**
   - Chỉ sao chép 5 package Python cần thiết (`_common`, `agents` gồm `agents/playbooks/**/*.yaml`, `feedback_collector`, `iris_mcp`, `mcp_common`) và đúng 4 module hợp đồng/hiển thị (`portal_wire.py`, `portal_case_contract.py`, `portal_review_contract.py`, `portal_case_view.py`) vào `<out>/listener/app/`.
   - Áp dụng danh sách cho phép (allowlist) chặt ở `listener/app/`: loại trừ mọi package ngoài 5 package trên, bộ mẫu/fixtures (`portal_review_fixtures.py`, `portal-contracts.py`), mã thử nghiệm (`release_one.py`, `lab_ingestion.py`, `refresh_lab.py`), `__pycache__`, dotfiles, `.env*`, khóa/chứng chỉ.
   - Trích đúng 6 thư viện đã ghim phiên bản (`==`) từ `python/requirements.txt` vào `<out>/listener/requirements.txt`: `fastapi`, `uvicorn`, `pydantic`, `httpx`, `PyYAML`, `cryptography` (`prometheus_client` là tuỳ chọn theo `python/_common/metrics.py`).
   - Biên dịch tĩnh toàn bộ `.py` và chạy kiểm thử import cô lập với duy nhất `PYTHONPATH=<out>/listener/app` kèm xác nhận `agents.content.baseline().hash`.
4. **Ghi `<out>/pack-manifest.json`** (git revision, thời điểm đóng gói UTC, lệnh chạy, danh sách **tên** biến môi trường runtime — không chứa giá trị bí mật — và SHA-256).

### 2.2 Chạy độc lập hoặc đóng container image bất biến

- **Chạy trực tiếp artifact Web (không cần `soc-portal/node_modules` gốc):**
  ```sh
  cd /path/to/portal-release/web
  NODE_ENV=production HOSTNAME=127.0.0.1 PORT=3000 node server.js
  ```
- **Đóng image container cho Web (không dùng `emptyDir`):**
  ```sh
  docker build -f soc-portal/tools/Dockerfile.web \
    --build-arg NODE_IMAGE=<local-pinned-node-24-image> \
    -t aletheia-soc/portal-web:<tag> \
    /path/to/portal-release/web
  ```
- **Chạy artifact Listener độc lập (venv cài từ wheelhouse nội bộ theo `<out>/listener/requirements.txt`):**
  ```sh
  PYTHONPATH=/path/to/portal-release/listener/app \
    /path/to/venv/bin/python -B -m iris_mcp.portal_listener
  ```
- **Hoặc đóng image Listener từ `AGENTS_IMAGE` cùng revision (khi chạy cạnh cụm hiện có):**
  ```sh
  docker build -f soc-portal/Dockerfile.listener \
    --build-arg AGENTS_IMAGE=<local-agents-image>:<tag> \
    -t aletheia-soc/portal-listener:<tag> .
  ```

---

## 3. Reverse Proxy TLS cùng hostname qua VPN nội bộ

Tham khảo mẫu cấu hình tại `soc-portal/tools/portal-nginx.conf.example`.

1. **Cùng hostname, khác cổng HTTPS với DFIR-IRIS:**
   - `soc-portal/src/lib/backend.ts` bắt buộc `PORTAL_ORIGIN` và `IRIS_SIGN_IN_URL` cùng `https:`, cùng `hostname`, khác `origin` (khác cổng); `PORTAL_ORIGIN` không có path/query/hash; `IRIS_SIGN_IN_URL` có đúng pathname `/login`.
   - Trình duyệt gửi cookie `session` (host-only, `Secure`, `SameSite=Lax`) của DFIR-IRIS sang Portal nhờ trùng hostname.
2. **Bắt buộc chứng chỉ Internal CA cho cả hai cổng (HSTS):**
   - `soc-portal/next.config.mjs` phát header `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
   - Ngay sau khi trình duyệt truy cập Portal, mọi cổng trên cùng hostname (gồm cổng `/login` của DFIR-IRIS) bị trình duyệt khóa cứng HTTPS tin cậy, không cho bỏ qua cảnh báo self-signed. Do đó **cả reverse proxy Portal và reverse proxy DFIR-IRIS phải dùng chứng chỉ từ Internal CA đã cài trên máy SOC Analyst, có SAN `DNS:<shared-host>`**.
3. **Khóa chặt tại edge proxy:**
   - Chỉ bind/chấp nhận dải VPN nội bộ (`allow <VPN_CIDR>; deny all;`); khối `default_server` dùng `ssl_reject_handshake on;` để cắt kết nối IP trực tiếp hoặc SNI lạ ngay ở TLS handshake.
   - `ssl_protocols TLSv1.2 TLSv1.3;`, `ssl_session_tickets off;`, `server_tokens off;`.
   - Kiểm khớp nguyên văn `$http_host` với `new URL(PORTAL_ORIGIN).host` (nếu cổng khác `443` phải gồm `:port`, ví dụ `"soc.example.invalid:8444"`), sai trả `421`.
   - Kiểm `if ($request_method != GET) { return 405; }` để chặn cả `HEAD` lẫn mọi phương thức ghi (`limit_except GET` trong nginx vẫn cho qua `HEAD`).
   - Ghi đè `X-Real-IP $remote_addr` từ IP nguồn VPN đã xác minh; xóa `Authorization`, `X-Portal-Client-Address`, `X-Middleware-Subrequest`, `X-Lab-View`.
   - Đặt `access_log off;` và `error_log ... warn;` (không bật `info`/`debug` tránh ghi `Cookie` hoặc query `cursor`/`run_id`).
   - Chuỗi timeout: listener tối đa ~`28.5s` (`12s` IRIS + `12s` ClickHouse + `4.5s` audit) `< 30s` timeout BFF (`backend.ts`) `< 35s` `proxy_read_timeout`.

---

## 4. Ranh giới cấu hình, tài khoản DB và membership

| Thành phần | Biến môi trường được phép | Cấm tuyệt đối |
|---|---|---|
| `portal-next` (BFF) | `PORTAL_ORIGIN`, `IRIS_SIGN_IN_URL`, `PORTAL_BACKEND_URL`, `PORTAL_CREDENTIAL_FILE`, `HOSTNAME`, `PORT` | `IRIS_*` API key, `CH_*` password, `PORTAL_MEMBERSHIP_DIR`, `PORTAL_MOCK=1`, `PORTAL_LAB_READONLY=1` |
| `portal-listener` | `PORTAL_CREDENTIAL_FILE`, `PORTAL_MEMBERSHIP_DIR`, `PORTAL_AUDIT_MARKER`, `IRIS_URL`, `TENANT_CUSTOMERS_DIR`, `CLICKHOUSE_HOST`, `CLICKHOUSE_HTTP_PORT`, `CH_PORTAL_READER_PASSWORD`, `CH_PORTAL_AUDIT_PASSWORD` | `IRIS_ADMIN_API_KEY`, `CH_STATE_WRITER_PASSWORD`, `CH_DECISION_WRITER_PASSWORD` (listener tự từ chối khởi động nếu có) |

- **ClickHouse (`soc-portal/tools/portal-access.sql`):** Chỉ áp dụng thủ công cho cài đặt mới sau khi tạo sẵn 3 tài khoản với mật khẩu ngẫu nhiên độc lập (`portal_view_definer` có `HOST NONE`; `portal_reader` và `portal_audit` giới hạn đúng IP của `portal-listener`). Nếu pod/host listener đổi IP, quản trị viên phải rà và cập nhật lại giới hạn IP tài khoản ClickHouse.
- **Nhật ký truy cập (`PORTAL_AUDIT_MARKER`):** Gắn thư mục/volume bền vững riêng cho từng replica listener (mặc định `/var/lib/portal/audit-gap`). Không dùng chung một file marker giữa nhiều replica.
- **Membership IRIS (`PORTAL_MEMBERSHIP_DIR`):** Chạy tiến trình làm mới tách biệt bên ngoài listener (`PYTHONPATH=<listener-app> python3 -B -m iris_mcp.portal_identity --user-id <ID>`, ví dụ mỗi 30 giây). Thư mục này gắn **chỉ đọc** vào listener với cùng UID; mỗi bản ghi quá `60` giây, thiếu file hoặc sai `user_id` đều khiến listener từ chối với `503`. Khi thu hồi quyền một analyst, dừng làm mới UID đó và xóa file `<uid>.json`.
- **Kiểm tra phân quyền analyst:** Dùng `PYTHONPATH=<listener-app> python3 -B -m iris_mcp.link_lab_analyst --user-id <ID> --user-uuid <UUID>` (mặc định chỉ đọc). Chỉ quản trị viên mới chạy thêm `--apply` sau khi xác minh tài khoản vì thao tác này cấp customer trên DFIR-IRIS (bao gồm cả quyền ghi trên IRIS).

---

## 5. Vòng đời khóa service (`PORTAL_CREDENTIAL_FILE`)

### 5.1 Hành vi thực tế ở cả 2 bên (từ mã nguồn)

1. **Phía BFF (`soc-portal/src/lib/backend.ts`):**
   - Đọc `PORTAL_CREDENTIAL_FILE` từ đĩa **trên mỗi request** (`readFile(..., 'utf8')`, không cache trong RAM).
   - Yêu cầu chuỗi sau `.trim()` khớp `/^[\x21-\x7e]{32,512}$/` (32–512 ký tự ASCII in được, không khoảng trắng). Thiếu file hoặc sai định dạng trả `502` rỗng (`Cache-Control: private, no-store`).
2. **Phía Listener (`python/iris_mcp/portal_listener.py`):**
   - Đọc `PORTAL_CREDENTIAL_FILE` **duy nhất 1 lần lúc khởi động tiến trình** trong `factory()`.
   - Kiểm tra đồng thời `not is_unset(credential)` (từ chối chuỗi rỗng hoặc tiền tố `REPLACE_`) và `re.fullmatch(r"[!-~]{32,512}", credential)`.
   - Ghim duy nhất một giá trị `self.bearer` bất biến trong bộ nhớ; so khớp bằng `hmac.compare_digest`. Sai khóa trả `403` rỗng trước khi lấy slot hoặc ghi audit log (BFF chuyển nguyên `403` rỗng; UI báo lỗi `502` vì không có `application/json`).
3. **Hệ quả bắt buộc biết trước khi xoay vòng:**
   - Wave 5 **chưa hỗ trợ hot-reload khóa ở listener và chưa có cửa sổ 2 khóa song song**.
   - Nếu ghi đè file/Secret tại chỗ mà không khởi động lại `portal-listener`, BFF đổi sang khóa mới ngay ở request kế tiếp trong khi listener vẫn giữ khóa cũ → **100% lệnh `/api/v1/*` lập tức trả `403`**.

### 5.2 Khởi tạo & cấp phát khóa

- Sinh khóa ngẫu nhiên bằng CSPRNG (không in ra màn hình/log/lịch sử shell, `umask 077`, không bắt đầu bằng `REPLACE_`):
  ```sh
  (umask 077; python3 -c 'import pathlib, secrets, sys; pathlib.Path(sys.argv[1]).write_text(secrets.token_urlsafe(48) + "\n")' /path/to/portal-service.key)
  chmod 0400 /path/to/portal-service.key
  ```
- Gắn file ở chế độ **chỉ đọc** cho đúng UID chạy `portal-next` và `portal-listener`. Không đưa vào image, git, biến môi trường plain-text hoặc `pack-manifest.json`.

### 5.3 Xoay vòng khóa service

- **Cách A — Cắt chuyển ngắn có kế hoạch (đơn giản nhất, gián đoạn ~1–2 giây):**
  1. Sinh khóa mới vào file tạm quyền `0400` cùng filesystem.
  2. Thay nguyên tử file khóa (`mv -f` trên host; hoặc trên cụm container tạo Secret bất biến mới `portal-service-key-<rev>` thay vì sửa Secret tại chỗ để tránh độ trễ sync 60–90 giây giữa hai pod).
  3. Khởi động lại ngay `portal-listener` (và `portal-next` nếu dùng Secret mới).
  4. Kiểm chứng qua VPN proxy: `GET /api/v1/session` không kèm cookie phải trả **`401`** (chứng minh xác thực service giữa BFF và listener đã khớp; `403`/`502` nghĩa là khóa vẫn lệch hoặc file lỗi).
- **Cách B — Không gián đoạn (blue/green ở reverse proxy khi cần):**
  1. Dựng cặp mới `(portal-next-b, portal-listener-b)` dùng khóa mới trên cổng nội bộ riêng.
  2. Kiểm `401` trên cặp B với `Host` đúng `PORTAL_ORIGIN` và `X-Real-IP` hợp lệ.
  3. Đổi `proxy_pass` ở nginx sang cặp B, kiểm `nginx -t` rồi `nginx -s reload`.
  4. Tắt cặp A và hủy file khóa cũ.
- **Thu hồi khẩn cấp khi nghi lộ khóa service:** Thực hiện ngay Cách A (cắt cặp khóa cũ ngay lập tức) và rà `soc_state.portal_access` cùng log lỗi reverse proxy.
- **Xoay vòng mật khẩu ClickHouse (`CH_PORTAL_READER_PASSWORD`, `CH_PORTAL_AUDIT_PASSWORD`):** Được đọc từ biến môi trường của tiến trình listener (`case_state.py`), nên phải cập nhật mật khẩu ở ClickHouse + Secret rồi khởi động lại `portal-listener`.

---

## 6. Kiểm tra sau triển khai, Khôi phục & Rollback

### 6.1 Cổng kiểm tối thiểu qua VPN proxy (không cần tạo case mới)

1. `Host` sai → `421` tại proxy (hoặc `403` nếu chạm BFF).
2. `POST /api/v1/cases` và `HEAD /api/v1/cases` → `405`.
3. `GET /api/v1/session`, `/api/v1/cases`, `/api/v1/alerts` không cookie → `401` và ghi nhận bản ghi từ chối (`no_tenant`) trong `soc_state.portal_access`.
4. Kết nối thẳng vào cổng `portal-next` từ mạng ngoài VPN/proxy phải bị tường lửa/NetworkPolicy chặn; request thiếu `X-Real-IP` hợp lệ trả `502`.
5. Xác nhận phiên đăng nhập SOC Analyst thật, đọc case có/chưa có ma trận, kiểm thu hồi membership (`< 60s`) và kiểm gián đoạn nhật ký phải được đo trực tiếp trên môi trường đích trước khi mở rộng sử dụng (khi chưa đo ghi rõ `UNVERIFIED`).

### 6.2 Khôi phục sự cố thường gặp

- **Tiến trình/pod `portal-next` hoặc `portal-listener` bị tạo lại:** Khởi động lại từ đúng artifact/image bất biến theo git revision trong `pack-manifest.json`, gắn lại `PORTAL_CREDENTIAL_FILE` (read-only), `PORTAL_MEMBERSHIP_DIR` (read-only ở listener), `TENANT_CUSTOMERS_DIR` (read-only ở listener) và volume bền vững `PORTAL_AUDIT_MARKER`. Không cần build lại hay chép tay vào `emptyDir`.
- **Lỗi `503 source_unreadable (iris)` hàng loạt:** Kiểm tra kết nối `IRIS_URL`, kiểm tra tiến trình làm mới `portal_identity` (file `<uid>.json` quá 60 giây hoặc thiếu quyền đọc UID).
- **Gián đoạn ghi nhật ký truy cập (`audit-gap`):** Không xóa tay file `PORTAL_AUDIT_MARKER` khi ClickHouse đang lỗi. Sau khi ClickHouse hồi phục, lượt đọc kế tiếp sẽ tự chèn bản ghi `kind=gap` (`since` → `until`) rồi mới gỡ marker; kiểm tra màn `/admin/audit` xác nhận khoảng gián đoạn đã hiện.
- **Lỗi `403` rỗng hoặc UI `502` sau xoay khóa:** Kiểm tra đồng bộ `PORTAL_CREDENTIAL_FILE` ở cả hai phía và khởi động lại `portal-listener` để nạp khóa mới.

### 6.3 Rollback

1. Dừng lưu lượng hoặc chuyển reverse proxy sang artifact/image của revision ổn định trước đó (vẫn giữ cấu hình VPN-only, không mở public).
2. Giữ nguyên schema và view chỉ đọc trong ClickHouse (`portal-access.sql` chỉ tạo bảng nhật ký và view không ảnh hưởng bảng gốc).
3. Chạy lại bộ kiểm tối thiểu ở mục 6.1 (`421`, `405`, `401`, không public ingress) và ghi nhận revision đang chạy.
