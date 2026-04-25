import sqlite3, os, time, json
from webob import Response
from ryu.app.wsgi import ControllerBase, route

DB_PATH = os.path.expanduser('~/traffic.db')

def db_query(sql, params=()):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def json_response(data):
    body = json.dumps(data, default=str)
    resp = Response(content_type='application/json',
                    charset='utf-8', body=body.encode())
    resp.headers['Access-Control-Allow-Origin'] = '*'
    return resp

class MonitorAPI(ControllerBase):
    def __init__(self, req, link, data, **cfg):
        super().__init__(req, link, data, **cfg)
        self.monitor_app = data['monitor_app']   # nhận reference trực tiếp

    @route('summary', '/api/summary', methods=['GET'])
    def summary(self, req, **kw):
        total    = db_query("SELECT COUNT(*) as c FROM port_stats")[0]['c']
        anomalies= db_query("SELECT COUNT(*) as c FROM anomalies")[0]['c']
        high     = db_query("SELECT COUNT(*) as c FROM anomalies WHERE level='HIGH'")[0]['c']
        warn     = db_query("SELECT COUNT(*) as c FROM anomalies WHERE level='WARN'")[0]['c']
        zscore   = db_query("SELECT COUNT(*) as c FROM anomalies WHERE level='ZSCORE'")[0]['c']
        return json_response({'total_records': total, 'total_anomalies': anomalies,
                              'high': high, 'warn': warn, 'zscore': zscore})

    @route('portstats', '/api/port_stats', methods=['GET'])
    def port_stats(self, req, **kw):
        rows = db_query('''
            SELECT dpid, port_no,
                   AVG(speed_rx) as avg_rx,
                   AVG(speed_tx) as avg_tx,
                   MAX(speed_rx+speed_tx) as peak
            FROM port_stats
            WHERE timestamp >= ? AND port_no != 4294967294
            GROUP BY dpid, port_no
            ORDER BY avg_rx+avg_tx DESC
        ''', (time.time()-60,))
        return json_response(rows)

    @route('history', '/api/history/{dpid}/{port_no}', methods=['GET'])
    def history(self, req, dpid, port_no, **kw):
        rows = db_query('''
            SELECT timestamp, speed_rx, speed_tx
            FROM port_stats
            WHERE dpid=? AND port_no=?
            ORDER BY timestamp DESC LIMIT 20
        ''', (int(dpid), int(port_no)))
        rows.reverse()
        return json_response(rows)

    @route('anomalies', '/api/anomalies', methods=['GET'])
    def anomalies(self, req, **kw):
        rows = db_query('''
            SELECT datetime(timestamp,'unixepoch','localtime') as time,
                   dpid, port_no, level, message, value, threshold
            FROM anomalies
            ORDER BY timestamp DESC LIMIT 20
        ''')
        return json_response(rows)

    @route('utilization', '/api/utilization', methods=['GET'])
    def utilization(self, req, **kw):
        rows = db_query('''
            SELECT dpid, port_no,
                   AVG(speed_rx+speed_tx) as avg_total
            FROM port_stats
            WHERE timestamp >= ? AND port_no != 4294967294
            GROUP BY dpid, port_no
        ''', (time.time()-60,))
        for r in rows:
            r['utilization_pct'] = round(r['avg_total'] / (50*1e6) * 100, 1)
        return json_response(rows)

    @route('choose_action', '/api/recommendations/{rec_id}/choose', methods=['POST'])
    def choose_action(self, req, rec_id, **kw):
        try:
            body       = json.loads(req.body)
            action_id  = body.get('action_id')
            action_type= body.get('action_type')
            param      = body.get('param', 0)
        except Exception:
            return json_response({'result': 'error', 'msg': 'invalid body'})

        conn = sqlite3.connect(DB_PATH)
        conn.execute(
            "UPDATE recommendations SET status='applied', chosen_action=? WHERE id=?",
            (action_id, int(rec_id)))
        conn.commit()
        conn.close()

        result = self._execute_chosen(int(rec_id), action_type, param)
        return json_response({'result': 'ok', 'action': result})

    def _execute_chosen(self, rec_id, action_type, param_mbps):
        conn = sqlite3.connect(DB_PATH)
        row  = conn.execute(
            "SELECT dpid, port_no FROM recommendations WHERE id=?", (rec_id,)
        ).fetchone()
        conn.close()
        if not row:
            return "Không tìm thấy"

        dpid    = row[0]
        port_no = row[1]
        monitor = self.monitor_app

        if dpid not in monitor.datapaths:
            return f"Switch s{dpid} không kết nối"

        if action_type == 'QoS' and param_mbps > 0:
            import subprocess
            port_name = f"s{dpid}-eth{port_no}"
            subprocess.run(f"sudo tc qdisc del dev {port_name} root 2>/dev/null", shell=True)
            r = subprocess.run(
                f"sudo tc qdisc add dev {port_name} root tbf "
                f"rate {param_mbps}mbit burst 10kb latency 50ms",
                shell=True, capture_output=True, text=True)
            if r.returncode == 0:
                return f"Đã giới hạn {port_name} xuống {param_mbps} Mbps"
            return f"Lỗi TC: {r.stderr}"

        elif action_type == 'BLOCK':
            datapath = monitor.datapaths[dpid]
            parser   = datapath.ofproto_parser
            ofproto  = datapath.ofproto
            match    = parser.OFPMatch(in_port=port_no)
            inst     = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, [])]
            mod      = parser.OFPFlowMod(datapath=datapath, priority=20,
                                          match=match, instructions=inst)
            datapath.send_msg(mod)
            return f"Đã block port s{dpid}/{port_no}"

        elif action_type == 'MONITOR':
            return "Ghi nhận — tiếp tục theo dõi"

        elif action_type == 'INVESTIGATE':
            return f"Hãy chạy: sudo ovs-ofctl -O OpenFlow13 dump-flows s{dpid}"

        return "Đã ghi nhận"

    @route('apply_rec', '/api/recommendations/{rec_id}/apply', methods=['POST'])
    def apply_rec(self, req, rec_id, **kw):
        conn = sqlite3.connect(DB_PATH)
        cur  = conn.execute(
            "SELECT * FROM recommendations WHERE id=?", (int(rec_id),)
        )
        row = cur.fetchone()
        conn.execute("UPDATE recommendations SET status='applied' WHERE id=?",
                     (int(rec_id),))
        conn.commit()

        result = 'khong tim thay goi y'
        if row:
            cols   = [d[0] for d in cur.description]
            rec    = dict(zip(cols, row))
            result = self._execute_action(rec)
        conn.close()
        return json_response({'result': 'ok', 'id': rec_id, 'action': result})

    @route('dismiss_rec', '/api/recommendations/{rec_id}/dismiss', methods=['POST'])
    def dismiss_rec(self, req, rec_id, **kw):
        conn = sqlite3.connect(DB_PATH)
        conn.execute("UPDATE recommendations SET status='dismissed' WHERE id=?",
                     (int(rec_id),))
        conn.commit()
        conn.close()
        return json_response({'result': 'ok', 'id': rec_id})

    def _execute_action(self, rec):
        action_type = rec['action_type']
        dpid        = rec['dpid']
        port_no     = rec['port_no']
        monitor     = self.monitor_app          # truy cập trực tiếp

        if dpid not in monitor.datapaths:
            return f"Khong tim thay switch s{dpid}"

        datapath = monitor.datapaths[dpid]
        parser   = datapath.ofproto_parser
        ofproto  = datapath.ofproto

        if action_type == 'QoS':
            try:
                import subprocess
                # Tìm interface tương ứng với port
                port_name = f"s{dpid}-eth{port_no}"
                # Xóa rule cũ nếu có
                subprocess.run(
                    f"sudo tc qdisc del dev {port_name} root 2>/dev/null",
                    shell=True)
                # Thêm rule giới hạn 10 Mbps
                subprocess.run(
                    f"sudo tc qdisc add dev {port_name} root tbf "
                    f"rate 10mbit burst 10kb latency 50ms",
                    shell=True, check=True)
                return f"Da gioi han {port_name} xuong 10 Mbps (TC)"
            except Exception as e:
                return f"Loi TC: {e}"
