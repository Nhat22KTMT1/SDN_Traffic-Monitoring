import sqlite3, os, time, statistics

DB_PATH = os.path.expanduser('~/traffic.db')

def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_conn()
    conn.execute('''CREATE TABLE IF NOT EXISTS recommendations (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp   REAL,
        dpid        INTEGER,
        port_no     INTEGER,
        level       TEXT,
        action_type TEXT,
        message     TEXT,
        root_cause  TEXT,
        actions_json TEXT,
        status      TEXT DEFAULT 'pending',
        chosen_action TEXT
    )''')
    conn.commit()
    conn.close()

import json

RULES = [
    {
        'name':       'high_bandwidth',
        'condition':  lambda speed, history: speed >= 20e6,
        'level':      'HIGH',
        'action_type':'QoS',
        'message':    lambda dpid, port, speed, **kw:
                      f"Port s{dpid}/{port} đang dùng {speed/1e6:.1f} Mbps — vượt ngưỡng cao (20 Mbps)",
        'root_cause': lambda dpid, port, speed, history, **kw:
                      f"Băng thông đo được {speed/1e6:.1f} Mbps vượt ngưỡng cho phép 20 Mbps. "
                      f"Nguyên nhân có thể do: (1) Host kết nối port s{dpid}/{port} đang truyền file lớn hoặc stream video, "
                      f"(2) Có ứng dụng chạy nền chiếm băng thông, "
                      f"(3) Có thể đang bị tấn công DDoS nếu nhiều port cùng tăng đột biến.",
        'actions':    lambda dpid, port, **kw: [
            {'id':'qos_10',  'label':'Giới hạn băng thông xuống 10 Mbps',
             'desc':'Áp dụng TC rate limiting 10 Mbps trên interface s{}-eth{}'.format(dpid,port),
             'type':'QoS', 'param': 10},
            {'id':'qos_20',  'label':'Giới hạn băng thông xuống 20 Mbps',
             'desc':'Áp dụng TC rate limiting 20 Mbps — mức an toàn vừa phải',
             'type':'QoS', 'param': 20},
            {'id':'monitor', 'label':'Theo dõi thêm 2 chu kỳ',
             'desc':'Chưa can thiệp, ghi nhận và theo dõi xem có tiếp tục tăng không',
             'type':'MONITOR', 'param': 0},
            {'id':'block',   'label':'Chặn toàn bộ traffic port này',
             'desc':'Áp dụng flow rule DROP — dùng khi nghi ngờ tấn công',
             'type':'BLOCK', 'param': 0},
        ],
    },
    {
        'name':       'warn_bandwidth',
        'condition':  lambda speed, history: 10e6 <= speed < 20e6,
        'level':      'WARN',
        'action_type':'MONITOR',
        'message':    lambda dpid, port, speed, **kw:
                      f"Port s{dpid}/{port} đang dùng {speed/1e6:.1f} Mbps — cần theo dõi",
        'root_cause': lambda dpid, port, speed, history, **kw:
                      f"Băng thông {speed/1e6:.1f} Mbps nằm trong vùng cảnh báo (10–20 Mbps). "
                      f"Mức này chưa nguy hiểm nhưng cần chú ý: nếu tiếp tục tăng trong 2–3 chu kỳ tiếp theo "
                      f"thì cần can thiệp. Kiểm tra xem host nào đang kết nối vào port s{dpid}/{port}.",
        'actions':    lambda dpid, port, **kw: [
            {'id':'monitor', 'label':'Tiếp tục theo dõi',
             'desc':'Ghi nhận, chờ thêm 2 chu kỳ polling (20 giây) rồi đánh giá lại',
             'type':'MONITOR', 'param': 0},
            {'id':'qos_15',  'label':'Giới hạn phòng ngừa 15 Mbps',
             'desc':'Áp dụng giới hạn nhẹ để tránh vượt ngưỡng HIGH',
             'type':'QoS', 'param': 15},
        ],
    },
    {
        'name':       'zscore_anomaly',
        'condition':  lambda speed, history: (
            len(history) >= 5 and
            statistics.stdev(history) > 0 and
            abs(speed - statistics.mean(history)) / statistics.stdev(history) >= 2.5
        ),
        'level':      'ZSCORE',
        'action_type':'INVESTIGATE',
        'message':    lambda dpid, port, speed, history, **kw:
                      f"Port s{dpid}/{port} bất thường thống kê "
                      f"(Z-score={abs(speed-statistics.mean(history))/statistics.stdev(history):.1f})",
        'root_cause': lambda dpid, port, speed, history, **kw: (
            f"Tốc độ hiện tại {speed/1e6:.1f} Mbps lệch {abs(speed-statistics.mean(history))/statistics.stdev(history):.1f} "
            f"độ lệch chuẩn so với baseline (TB={statistics.mean(history)/1e6:.1f} Mbps, "
            f"SD={statistics.stdev(history)/1e6:.1f} Mbps). "
            f"Nguyên nhân thường gặp: (1) Có luồng dữ liệu mới xuất hiện đột ngột, "
            f"(2) Host vừa bắt đầu truyền dữ liệu lớn, "
            f"(3) Có thể là dấu hiệu sớm của tấn công mạng."
        ),
        'actions':    lambda dpid, port, **kw: [
            {'id':'investigate', 'label':'Điều tra — xem flow table',
             'desc':f"Chạy dump-flows s{dpid} để xem luồng nào đang chiếm băng thông",
             'type':'INVESTIGATE', 'param': 0},
            {'id':'qos_10',      'label':'Giới hạn phòng ngừa 10 Mbps',
             'desc':'Giới hạn băng thông để ngăn leo thang nếu đây là tấn công',
             'type':'QoS', 'param': 10},
            {'id':'monitor',     'label':'Theo dõi thêm',
             'desc':'Chưa can thiệp, chờ thêm dữ liệu để xác nhận',
             'type':'MONITOR', 'param': 0},
        ],
    },
    {
        'name':       'sustained_high',
        'condition':  lambda speed, history: (
            len(history) >= 3 and all(s >= 15e6 for s in history[-3:])
        ),
        'level':      'HIGH',
        'action_type':'BLOCK',
        'message':    lambda dpid, port, speed, **kw:
                      f"Port s{dpid}/{port} duy trì băng thông cao liên tục 3 chu kỳ",
        'root_cause': lambda dpid, port, speed, history, **kw:
                      f"Băng thông duy trì trên 15 Mbps trong 3 chu kỳ liên tiếp "
                      f"({[round(s/1e6,1) for s in history[-3:]]} Mbps). "
                      f"Đây là dấu hiệu nghiêm trọng: có thể là tấn công DDoS, "
                      f"worm lan truyền trong mạng, hoặc ứng dụng bị lỗi gây flood. "
                      f"Cần can thiệp ngay.",
        'actions':    lambda dpid, port, **kw: [
            {'id':'block',   'label':'Chặn ngay — DROP toàn bộ traffic',
             'desc':f"Cài flow rule priority=20 DROP trên port s{dpid}/{port}. Dùng khi nghi ngờ tấn công",
             'type':'BLOCK', 'param': 0},
            {'id':'qos_5',   'label':'Giới hạn khẩn cấp 5 Mbps',
             'desc':'Hạn chế tối đa băng thông để giảm thiểu thiệt hại trong khi điều tra',
             'type':'QoS', 'param': 5},
            {'id':'qos_10',  'label':'Giới hạn 10 Mbps',
             'desc':'Giới hạn vừa phải, vẫn cho phép traffic hợp lệ đi qua',
             'type':'QoS', 'param': 10},
        ],
    },
]

class DecisionEngine:
    def __init__(self):
        self.speed_history = {}
        init_db()

    def run_once(self):
        conn = get_conn()
        rows = conn.execute('''
            SELECT dpid, port_no, AVG(speed_rx+speed_tx) as avg_speed
            FROM port_stats
            WHERE timestamp >= ? AND port_no != 4294967294
            GROUP BY dpid, port_no
        ''', (time.time()-15,)).fetchall()
        conn.close()

        new_recs = 0
        for row in rows:
            dpid    = row['dpid']
            port_no = row['port_no']
            speed   = row['avg_speed'] or 0
            key     = (dpid, port_no)
            history = self.speed_history.setdefault(key, [])

            for rule in RULES:
                try:
                    if rule['condition'](speed=speed, history=history):
                        conn = get_conn()
                        existing = conn.execute('''
                            SELECT id FROM recommendations
                            WHERE dpid=? AND port_no=? AND action_type=?
                              AND status='pending' AND timestamp >= ?
                        ''', (dpid, port_no, rule['action_type'],
                              time.time()-60)).fetchone()
                        conn.close()
                        if existing:
                            continue

                        msg        = rule['message'](dpid=dpid, port=port_no, speed=speed, history=history)
                        root_cause = rule['root_cause'](dpid=dpid, port=port_no, speed=speed, history=history)
                        actions    = rule['actions'](dpid=dpid, port=port_no)

                        conn = get_conn()
                        conn.execute('''INSERT INTO recommendations
                            (timestamp,dpid,port_no,level,action_type,
                             message,root_cause,actions_json,status)
                            VALUES (?,?,?,?,?,?,?,?,?)''',
                            (time.time(), dpid, port_no,
                             rule['level'], rule['action_type'],
                             msg, root_cause, json.dumps(actions), 'pending'))
                        conn.commit()
                        conn.close()
                        print(f"  [GỢI Ý {rule['level']}] {msg}")
                        new_recs += 1
                except Exception as e:
                    print(f"  [ERR] {e}")

            history.append(speed)
            if len(history) > 20:
                history.pop(0)

        return new_recs

    def loop(self, interval=10):
        print("Decision Engine dang chay...")
        while True:
            n = self.run_once()
            if n:
                print(f"  → Sinh {n} goi y moi")
            time.sleep(interval)

if __name__ == '__main__':
    DecisionEngine().loop()
