Hệ thống giám sát lưu lượng mạng trên nền tảng SDN sử dụng Ryu Controller, OpenFlow 1.3 và Mininet.

---

## Yêu cầu hệ thống

- Ubuntu 20.04 / 22.04
- Python 3.10
- Mininet
- Ryu Controller
- Open vSwitch (OVS)

---

## Cài đặt
```bash
# Cài Mininet
sudo apt-get install mininet

# Cài Ryu
pip install ryu

# Cài thư viện Python cần thiết
pip install webob eventlet
├── topo.py              # Topology Mininet (3 switch, 8 host)
├── monitor.py           # Ryu app: thu thập stats + REST API
├── api_server.py        # REST API handlers
├── decision_engine.py   # Sinh gợi ý hành động tự động
├── analysis.py          # Phân tích thông minh từ DB
├── dashboard.html       # Giao diện web
├── serve.py             # Web server cho dashboard
└── traffic.db           # SQLite database (tự tạo khi chạy)
---

## Cách chạy

Cần mở **4 terminal** riêng biệt, chạy theo đúng thứ tự:

### Terminal 1 — Ryu Controller + REST API
```bash
ryu-manager ~/monitor.py
```
Chờ thấy dòng:
loading app monitor.py
creating context wsgi
Switch 1 connected
Switch 2 connected
Switch 3 connected

### Terminal 2 — Mininet Topology
```bash
sudo mn -c          # dọn sạch session cũ
sudo python3 ~/topo.py
```
Kiểm tra trong Mininet CLI:mininet> pingall    # phải thấy 0% dropped

### Terminal 3 — Decision Engine
```bash
python3 ~/decision_engine.py
```
Chờ thấy:Decision Engine dang chay...

### Terminal 4 — Web Server Dashboard
```bash
python3 ~/serve.py
```
Chờ thấy:Dashboard chay tai: http://127.0.0.1:9090/dashboard.html

## Truy cập Dashboard

Mở trình duyệt, vào địa chỉ:http://127.0.0.1:9090/dashboard.html

---

## Tạo traffic để test

Trong Mininet CLI (Terminal 2):
```bash
# Test ngắn
mininet> iperf h1 h6

# Traffic kéo dài 5 phút để test đầy đủ
mininet> h6 iperf -s &
mininet> h1 iperf -c 10.0.0.6 -t 300 &

# Nhiều luồng song song
mininet> h6 iperf -s &
mininet> h7 iperf -s &
mininet> h8 iperf -s &
mininet> h1 iperf -c 10.0.0.6 -t 300 &
mininet> h2 iperf -c 10.0.0.7 -t 300 &
mininet> h3 iperf -c 10.0.0.8 -t 300 &

# Dừng traffic
mininet> h1 kill %1
mininet> h6 kill %1
```

---

## Kiểm tra hệ thống
```bash
# Xem dữ liệu đã thu thập
sqlite3 ~/traffic.db "SELECT COUNT(*) FROM port_stats;"

# Xem cảnh báo
sqlite3 ~/traffic.db "SELECT level, message FROM anomalies ORDER BY id DESC LIMIT 5;"

# Xem gợi ý hành động
sqlite3 ~/traffic.db "SELECT action_type, message, status FROM recommendations ORDER BY id DESC LIMIT 5;"

# Xem flow rules trên switch
sudo ovs-ofctl -O OpenFlow13 dump-flows s1

# Xem meter rules
sudo ovs-ofctl -O OpenFlow13 dump-meters s1
```

---

## REST API

| Method | Endpoint | Mô tả |
|--------|----------|-------|
| GET | /api/summary | Tổng quan hệ thống |
| GET | /api/port_stats | Thống kê port hiện tại |
| GET | /api/history/{dpid}/{port} | Lịch sử băng thông |
| GET | /api/anomalies | Danh sách cảnh báo |
| GET | /api/utilization | Link utilization % |
| GET | /api/recommendations | Danh sách gợi ý |
| POST | /api/recommendations/{id}/apply | Áp dụng gợi ý |
| POST | /api/recommendations/{id}/dismiss | Bỏ qua gợi ý |

---

## Áp dụng gợi ý thủ công qua curl
```bash
# Lấy id gợi ý QoS đang pending
sqlite3 ~/traffic.db "SELECT id, dpid, port_no, action_type FROM recommendations WHERE action_type='QoS' AND status='pending' LIMIT 3;"

# Áp dụng (thay ID thực)
curl -X POST http://127.0.0.1:8080/api/recommendations/ID/apply

# Kiểm tra meter rule đã xuống switch
sudo ovs-ofctl -O OpenFlow13 dump-meters s1
```

---

## Reset toàn bộ
```bash
# Xóa flow và meter rules
sudo ovs-ofctl -O OpenFlow13 del-flows s1
sudo ovs-ofctl -O OpenFlow13 del-meters s1

# Xóa database (bắt đầu lại từ đầu)
rm ~/traffic.db

# Dọn sạch Mininet
sudo mn -c
```

---

## Các giai đoạn đã hoàn thành

| Giai đoạn | Mô tả | Trạng thái |
|-----------|-------|------------|
| GĐ 1 | Cài đặt môi trường | Xong |
| GĐ 2 | Topology Mininet | Xong |
| GĐ 3 | Thu thập flow & port stats | Xong |
| GĐ 4 | Phát hiện bất thường | Xong |
| GĐ 5 | Lưu trữ time-series SQLite | Xong |
| GĐ 6 | Phân tích thông minh | Xong |
| GĐ 7 | REST API + Dashboard | Xong |
| GĐ 8 | Decision Engine | Xong |
| GĐ 9 | Hiển thị gợi ý trên dashboard | Xong |
| GĐ 10 | Thực thi QoS qua OpenFlow Meter | Đang test |
| GĐ 11 | Kiểm thử 3 kịch bản | Chưa làm |
| GĐ 12 | Báo cáo + Demo | Chưa làm |
EOF
