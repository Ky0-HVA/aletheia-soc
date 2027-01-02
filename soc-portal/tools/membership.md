# Vận hành bộ đồng bộ thành viên SOC Portal

Tài liệu này mô tả cách vận hành tiến trình đồng bộ danh sách thành viên SOC tách biệt cho SOC Portal bản chỉ đọc (dựa trên `identity.portal_account` của DFIR-IRIS v2.4.29).

## 1. Ranh giới tin cậy (bắt buộc)

- **Chạy tách biệt khỏi `portal_listener`:** chỉ tiến trình đồng bộ giữ `IRIS_ADMIN_API_KEY` (quyền đọc `GET /manage/users/{uid}` qua `iris_mcp.identity.portal_account`). Tuyệt đối **không** cấp `IRIS_ADMIN_API_KEY` hoặc mật khẩu ghi ClickHouse cho `portal_listener` hay Next.js BFF.
- **Chỉ đọc IRIS:** bộ đồng bộ không gọi bất kỳ API ghi nào trên IRIS và không tự thay đổi nhóm, tài khoản hay customer của người dùng. Việc gán customer `lab` vẫn là thao tác quản trị riêng (`PYTHONPATH=python python3 -m iris_mcp.link_lab_analyst --user-id ID --user-uuid UUID`, mặc định chỉ đọc).
- **Không dùng tài khoản giả trên lab:** chỉ khai báo ID người thật đang hoạt động trong IRIS, thuộc **đúng một** nhóm SOC (`SOC Analysts`, `SOC Leads`, hoặc `SOC Engineers`), không phải tài khoản dịch vụ, không thuộc nhóm/tên đăng nhập quản trị (`admin`, `administrator`, `aletheia`, `kira`, `tora`, `vera`) và không có cờ quyền `server_administrator`.
- **Không trộn tenant:** gắn cùng `TENANT_CUSTOMERS_DIR` với `portal_listener`. Bộ đồng bộ chỉ giữ duy nhất customer ánh xạ tới `lab`, loại bỏ customer của tenant khác, và xóa toàn bộ bản ghi nếu ánh xạ thiếu `lab` hoặc hai tenant dùng chung một customer.

## 2. Thư mục trao đổi (`PORTAL_MEMBERSHIP_DIR`)

- Dùng một thư mục cục bộ tuyệt đối, **không phải symlink** (ví dụ volume `emptyDir` dùng chung trong cùng pod hoặc thư mục riêng trên máy quản trị), sở hữu bởi cùng UID hệ điều hành không phải root với `portal_listener` (`UID 1000`, quyền thư mục `0700`).
- Gắn thư mục ở chế độ **đọc-ghi (`rw`)** vào tiến trình đồng bộ và chế độ **chỉ đọc (`ro`)** vào `portal_listener`. Không gắn cho Next.js BFF.
- Mỗi bản ghi `<uid>.json` được ghi nguyên tử (`0600`) và chỉ chứa 8 trường tối thiểu (`user_id`, `user_uuid`, `user_login`, `user_name`, `user_active`, `user_is_service_account`, `user_groups`, `user_customers`) kèm mốc `checked` và `expires_at`. Email, API key và quyền quản trị không bao giờ được ghi ra đĩa.

## 3. Khai báo danh sách ID và chạy định kỳ

Tạo tệp danh sách ID thành viên SOC đã duyệt (mỗi dòng một ID nguyên dương hoặc cách nhau bằng dấu phẩy; dòng bắt đầu bằng `#` là ghi chú):

```text
# Danh sách ID thành viên SOC trên DFIR-IRIS (người thật, không dùng tài khoản quản trị/dịch vụ)
8
9
```

Chạy định kỳ từ thư mục gốc repo (tệp danh sách được đọc lại ở mỗi chu kỳ; khuyến nghị `--interval 20`, bắt buộc `< --ttl <= 60`):

```sh
export IRIS_URL="https://dfir-iris:8000"
export PORTAL_MEMBERSHIP_DIR="/var/run/portal-membership"
export TENANT_CUSTOMERS_DIR="/etc/aletheia-tenant-customers"
# IRIS_ADMIN_API_KEY được nạp từ Secret riêng của tiến trình đồng bộ, không truyền sang portal_listener.

PYTHONPATH=python:scripts python3 -m iris_mcp.portal_identity \
  --user-ids-file /etc/portal/soc-user-ids.txt \
  --watch --interval 20 --ttl 60
```

- Có thể chạy 1 lần (bỏ `--watch`) hoặc dùng biến môi trường `PORTAL_MEMBERSHIP_USER_IDS_FILE` / `PORTAL_MEMBERSHIP_USER_IDS` / cờ `--user-id ID` lặp lại.
- **Hạn cứng dưới 60 giây kể cả khi IRIS chậm:** mốc `checked` lấy trước khi gọi IRIS và kết hợp đồng hồ đơn điệu (`min(started_wall, now - elapsed)`). Lượt đọc chậm `>= 60s` (hoặc `>= --ttl`) bị từ chối trước khi xuất bản và xóa ngay bản ghi cũ; thời gian chờ chu kỳ sau trừ phần đã chạy để tránh trôi lịch.

## 4. Thu hồi và bỏ người khỏi danh sách

- **Thu hồi tự động theo vòng:** khi bỏ ID khỏi tệp danh sách, đầu chu kỳ kế tiếp lập tức xóa `<uid>.json` (tránh sót file cũ). Nếu người dùng bị khóa, rời nhóm SOC, vào thêm nhóm thứ hai, có quyền `server_administrator`, hoặc truy vấn IRIS lỗi/quá hạn, `<uid>.json` bị xóa ngay trong chu kỳ đó. Nếu tệp danh sách bị hỏng/không đọc được, bộ đồng bộ fail-closed và xóa toàn bộ bản ghi.
- **Thu hồi tức thời ngoài chu kỳ (không cần gọi IRIS):**

```sh
# Thu hồi một hoặc nhiều ID ngay lập tức (nhớ xóa ID đó khỏi tệp danh sách trước/đồng thời)
PYTHONPATH=python:scripts python3 -m iris_mcp.portal_identity --revoke 8

# Thu hồi toàn bộ thành viên đang lưu đệm
PYTHONPATH=python:scripts python3 -m iris_mcp.portal_identity --revoke-all
```

## 5. Kiểm thử hồi quy và phạm vi chưa kiểm trên lab

Chạy kiểm thử đơn vị ngoại tuyến từ thư mục gốc repo:

```sh
PYTHONPATH=python:scripts python3 -m unittest \
  scripts/tests/test_portal_directory.py \
  scripts/tests/test_portal_store.py -v
```

Trạng thái **UNVERIFIED trên lab thực tế:** phiên đăng nhập trình duyệt thật qua DFIR-IRIS v2.4.29 với tài khoản thành viên SOC thật, độ trễ và hành vi thu hồi dưới tải thực tế cùng ingress VPN dùng chung hostname chưa được đo trên cụm lab.

Lệnh `--user-id` chạy một lần chỉ cập nhật những ID đã chỉ định. Chế độ `--watch`, file và danh sách khai báo qua môi trường quản lý toàn bộ danh sách. Chạy đúng một tiến trình ghi cho mỗi thư mục. Chỉ các file có tên UID hợp lệ mới thuộc phạm vi dọn quyền.
