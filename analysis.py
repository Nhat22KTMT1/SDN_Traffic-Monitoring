import sqlite3
import os
import time
import statistics

DB_PATH = os.path.expanduser('~/traffic.db')

def get_conn():
    return sqlite3.connect(DB_PATH)

# ─── 1. Top N host đang chiếm băng thông nhất ─────────────────────
def top_bandwidth_ports(n=5, last_seconds=60):
    conn = get_conn()
    cutoff = time.time() - last_seconds
    rows = conn.execute('''
        SELECT dpid, port_no,
               AVG(speed_rx) as avg_rx,
               AVG(speed_tx) as avg_tx,
               MAX(speed_rx + speed_tx) as peak
        FROM port_stats
        WHERE timestamp >= ?
          AND port_no != 4294967294
        GROUP BY dpid, port_no
        ORDER BY avg_rx + avg_tx DESC
        LIMIT ?
    ''', (cutoff, n)).fetchall()
    conn.close()

    print(f"\n=== Top {n} port băng thông cao nhất (60s gần nhất) ===")
    print(f"  {'Switch':<10} {'Port':<8} {'Avg RX':>10} {'Avg TX':>10} {'Peak':>10}")
    print(f"  {'-'*52}")
    for dpid, port_no, avg_rx, avg_tx, peak in rows:
        print(f"  s{dpid:<9} {port_no:<8} "
              f"{avg_rx/1e6:>8.2f}M {avg_tx/1e6:>8.2f}M "
              f"{peak/1e6:>8.2f}M")
    return rows

# ─── 2. Xu hướng băng thông (moving average 5 điểm) ──────────────
def bandwidth_trend(dpid, port_no, last_n=10):
    conn = get_conn()
    rows = conn.execute('''
        SELECT timestamp, speed_rx, speed_tx
        FROM port_stats
        WHERE dpid=? AND port_no=?
          AND port_no != 4294967294
        ORDER BY timestamp DESC
        LIMIT ?
    ''', (dpid, port_no, last_n)).fetchall()
    conn.close()

    if len(rows) < 3:
        return 'unknown'

    rows = list(reversed(rows))
    speeds = [r[1] + r[2] for r in rows]

    # Moving average 3 điểm
    ma = []
    for i in range(2, len(speeds)):
        ma.append(statistics.mean(speeds[i-2:i+1]))

    # Xu hướng: so sánh nửa đầu và nửa sau MA
    mid = len(ma) // 2
    if not mid:
        return 'stable'

    first_half = statistics.mean(ma[:mid])
    second_half = statistics.mean(ma[mid:])

    if second_half > first_half * 1.2:
        trend = 'TANG'
    elif second_half < first_half * 0.8:
        trend = 'GIAM'
    else:
        trend = 'ON_DINH'

    print(f"\n=== Xu hướng s{dpid} port {port_no} ===")
    print(f"  Speeds (Mbps): {[round(s/1e6,1) for s in speeds]}")
    print(f"  Moving avg:    {[round(m/1e6,1) for m in ma]}")
    print(f"  Ket luan:      {trend}")
    return trend

# ─── 3. So sánh với baseline (trung bình lịch sử) ────────────────
def compare_baseline(dpid, port_no):
    conn = get_conn()

    # Baseline: tất cả dữ liệu trừ 60s gần nhất
    cutoff = time.time() - 60
    baseline = conn.execute('''
        SELECT AVG(speed_rx + speed_tx)
        FROM port_stats
        WHERE dpid=? AND port_no=? AND timestamp < ?
    ''', (dpid, port_no, cutoff)).fetchone()[0]

    # Hiện tại: 60s gần nhất
    current = conn.execute('''
        SELECT AVG(speed_rx + speed_tx)
        FROM port_stats
        WHERE dpid=? AND port_no=? AND timestamp >= ?
    ''', (dpid, port_no, cutoff)).fetchone()[0]

    conn.close()

    if not baseline or not current:
        print(f"  s{dpid} port {port_no}: chua du du lieu baseline")
        return

    diff_pct = (current - baseline) / max(baseline, 1) * 100
    status = 'BINH_THUONG'
    if diff_pct > 50:
        status = 'CAO_BAT_THUONG'
    elif diff_pct < -50:
        status = 'THAP_BAT_THUONG'

    print(f"\n=== So sanh baseline s{dpid} port {port_no} ===")
    print(f"  Baseline TB: {baseline/1e6:.2f} Mbps")
    print(f"  Hien tai TB: {current/1e6:.2f} Mbps")
    print(f"  Chenh lech:  {diff_pct:+.1f}%  → {status}")

# ─── 4. Tóm tắt tổng quan hệ thống ──────────────────────────────
def system_summary():
    conn = get_conn()
    total_records = conn.execute("SELECT COUNT(*) FROM port_stats").fetchone()[0]
    total_anomalies = conn.execute("SELECT COUNT(*) FROM anomalies").fetchone()[0]
    high_count = conn.execute(
        "SELECT COUNT(*) FROM anomalies WHERE level='HIGH'").fetchone()[0]
    warn_count = conn.execute(
        "SELECT COUNT(*) FROM anomalies WHERE level='WARN'").fetchone()[0]
    conn.close()

    print(f"\n{'='*50}")
    print(f"  TONG QUAN HE THONG")
    print(f"{'='*50}")
    print(f"  Tong ban ghi port_stats : {total_records:,}")
    print(f"  Tong canh bao           : {total_anomalies}")
    print(f"    - Muc HIGH            : {high_count}")
    print(f"    - Muc WARN            : {warn_count}")
    print(f"{'='*50}")

if __name__ == '__main__':
    system_summary()
    top_bandwidth_ports(n=5, last_seconds=120)
    bandwidth_trend(dpid=1, port_no=1)
    bandwidth_trend(dpid=1, port_no=2)
    compare_baseline(dpid=1, port_no=1)
    compare_baseline(dpid=1, port_no=2)

# ─── 5. Packet loss và error rate ────────────────────────────────
def packet_loss_analysis():
    conn = get_conn()
    # Đọc trực tiếp từ port_stats — cần thêm cột vào DB sau
    # Tạm thời tính từ tỉ lệ speed_rx/speed_tx lệch nhau
    rows = conn.execute('''
        SELECT dpid, port_no,
               AVG(speed_rx) as avg_rx,
               AVG(speed_tx) as avg_tx
        FROM port_stats
        WHERE timestamp >= ?
        GROUP BY dpid, port_no
        HAVING avg_rx > 0 OR avg_tx > 0
    ''', (time.time() - 120,)).fetchall()
    conn.close()

    print(f"\n=== Phan tich can bang luong (RX vs TX) ===")
    print(f"  {'Switch':<8} {'Port':<6} {'RX Mbps':>10} {'TX Mbps':>10} {'Lech':>10}")
    print(f"  {'-'*48}")
    for dpid, port_no, avg_rx, avg_tx in rows:
        if port_no == 4294967294:
            continue
        diff = abs(avg_rx - avg_tx)
        note = ' <- mat can bang' if diff > 5e6 else ''
        print(f"  s{dpid:<7} {port_no:<6} "
              f"{avg_rx/1e6:>10.2f} {avg_tx/1e6:>10.2f} "
              f"{diff/1e6:>8.2f}M{note}")

# ─── 6. Top IP nguồn gửi nhiều nhất (từ flow stats) ─────────────
def top_src_flows():
    conn = get_conn()
    rows = conn.execute('''
        SELECT match_str, SUM(bytes) as total_bytes, COUNT(*) as flow_count
        FROM flow_stats
        WHERE timestamp >= ?
        GROUP BY match_str
        ORDER BY total_bytes DESC
        LIMIT 8
    ''', (time.time() - 120,)).fetchall()
    conn.close()

    print(f"\n=== Top flow theo luong bytes (2 phut gan nhat) ===")
    print(f"  {'Match':<45} {'Bytes':>12} {'Flows':>6}")
    print(f"  {'-'*66}")
    for match_str, total_bytes, flow_count in rows:
        short = match_str[:43] + '..' if len(match_str) > 45 else match_str
        print(f"  {short:<45} {total_bytes:>12,} {flow_count:>6}")

# ─── 7. Link utilization % so với capacity ───────────────────────
def link_utilization(capacity_mbps=50):
    conn = get_conn()
    rows = conn.execute('''
        SELECT dpid, port_no,
               AVG(speed_rx + speed_tx) as avg_total
        FROM port_stats
        WHERE timestamp >= ?
          AND port_no != 4294967294
        GROUP BY dpid, port_no
        ORDER BY avg_total DESC
    ''', (time.time() - 60,)).fetchall()
    conn.close()

    capacity = capacity_mbps * 1e6
    print(f"\n=== Link utilization % (capacity={capacity_mbps}Mbps) ===")
    print(f"  {'Switch':<8} {'Port':<6} {'Util%':>8} {'Trang thai'}")
    print(f"  {'-'*40}")
    for dpid, port_no, avg_total in rows:
        pct = avg_total / capacity * 100
        if pct >= 80:
            status = 'NGUY HIEM'
        elif pct >= 50:
            status = 'CAO'
        elif pct >= 20:
            status = 'TRUNG BINH'
        else:
            status = 'THAP'
        bar = '#' * int(pct / 5) + '-' * (20 - int(pct / 5))
        print(f"  s{dpid:<7} {port_no:<6} {pct:>7.1f}% [{bar}] {status}")

# Chạy thêm 3 hàm mới
packet_loss_analysis()
top_src_flows()
link_utilization(capacity_mbps=50)
