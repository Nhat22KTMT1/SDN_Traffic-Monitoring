from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet
from ryu.lib import hub
import time
import sqlite3
import os
import statistics
from ryu.app.wsgi import WSGIApplication
from api_server import MonitorAPI

DB_PATH = os.path.expanduser('~/traffic.db')

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS port_stats (
        id        INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp REAL,
        dpid      INTEGER,
        port_no   INTEGER,
        rx_bytes  INTEGER,
        tx_bytes  INTEGER,
        speed_rx  REAL,
        speed_tx  REAL
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS flow_stats (
        id        INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp REAL,
        dpid      INTEGER,
        priority  INTEGER,
        packets   INTEGER,
        bytes     INTEGER,
        duration  INTEGER,
        match_str TEXT
    )''')
    c.execute('''CREATE TABLE IF NOT EXISTS anomalies (
        id        INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp REAL,
        dpid      INTEGER,
        port_no   INTEGER,
        metric    TEXT,
        value     REAL,
        threshold REAL,
        level     TEXT,
        message   TEXT
    )''')
    conn.commit()
    conn.close()

class TrafficMonitor(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    POLL_INTERVAL = 10
    THRESHOLD_HIGH_BW = 20 * 1e6
    THRESHOLD_WARN_BW = 10 * 1e6
    ZSCORE_THRESHOLD  = 2.5
    _CONTEXTS = {'wsgi': WSGIApplication}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port   = {}
        self.datapaths     = {}
        self.port_stats    = {}
        self.flow_stats    = {}
        self.prev_bytes    = {}
        self.speed_history = {}
        init_db()
        self.monitor_thread = hub.spawn(self._monitor_loop)
        wsgi = kwargs['wsgi']
        wsgi.register(MonitorAPI, {'monitor_app': self})
        self.monitor_thread = hub.spawn(self._monitor_loop)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        self.datapaths[datapath.id] = datapath
        self._install_table_miss(datapath)
        self.logger.info("Switch %s connected", datapath.id)

    def _install_table_miss(self, datapath):
        ofproto = datapath.ofproto
        parser  = datapath.ofproto_parser
        match   = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        inst = [parser.OFPInstructionActions(
                    ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(datapath=datapath, priority=0,
                                match=match, instructions=inst)
        datapath.send_msg(mod)

    def _add_flow(self, datapath, priority, match, actions):
        ofproto = datapath.ofproto
        parser  = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(
                    ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                match=match, instructions=inst)
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg      = ev.msg
        datapath = msg.datapath
        ofproto  = datapath.ofproto
        parser   = datapath.ofproto_parser
        in_port  = msg.match['in_port']
        dpid     = datapath.id
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None:
            return
        dst, src = eth.dst, eth.src
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port
        out_port = self.mac_to_port[dpid].get(dst, ofproto.OFPP_FLOOD)
        actions  = [parser.OFPActionOutput(out_port)]
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst, eth_src=src)
            self._add_flow(datapath, 1, match, actions)
        data = msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        out  = parser.OFPPacketOut(
            datapath=datapath, buffer_id=msg.buffer_id,
            in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

    def _monitor_loop(self):
        while True:
            for dp in list(self.datapaths.values()):
                self._request_port_stats(dp)
                self._request_flow_stats(dp)
            hub.sleep(self.POLL_INTERVAL)

    def _request_port_stats(self, datapath):
        parser  = datapath.ofproto_parser
        ofproto = datapath.ofproto
        req = parser.OFPPortStatsRequest(datapath, 0, ofproto.OFPP_ANY)
        datapath.send_msg(req)

    def _request_flow_stats(self, datapath):
        parser = datapath.ofproto_parser
        req = parser.OFPFlowStatsRequest(datapath)
        datapath.send_msg(req)

    def _check_anomaly(self, dpid, port_no, speed_rx, speed_tx, now):
        key     = (dpid, port_no)
        history = self.speed_history.setdefault(key, [])
        speed   = max(speed_rx, speed_tx)
        anomaly = None
        if speed >= self.THRESHOLD_HIGH_BW:
            anomaly = ('HIGH', speed, self.THRESHOLD_HIGH_BW,
                       f"s{dpid} port {port_no}: {speed/1e6:.1f} Mbps vuot nguong cao")
        elif speed >= self.THRESHOLD_WARN_BW:
            anomaly = ('WARN', speed, self.THRESHOLD_WARN_BW,
                       f"s{dpid} port {port_no}: {speed/1e6:.1f} Mbps vuot nguong canh bao")
        elif len(history) >= 5:
            mean = statistics.mean(history)
            std  = statistics.stdev(history)
            if std > 0:
                zscore = abs(speed - mean) / std
                if zscore >= self.ZSCORE_THRESHOLD:
                    anomaly = ('ZSCORE', speed, mean,
                               f"s{dpid} port {port_no}: Z-score={zscore:.2f} bat thuong")
        if anomaly:
            level, value, threshold, msg = anomaly
            print(f"\n  *** [{level}] {msg} ***")
            conn = sqlite3.connect(DB_PATH)
            conn.execute('''INSERT INTO anomalies
                (timestamp,dpid,port_no,metric,value,threshold,level,message)
                VALUES (?,?,?,?,?,?,?,?)''',
                (now, dpid, port_no, 'bandwidth', value, threshold, level, msg))
            conn.commit()
            conn.close()
        history.append(speed)
        if len(history) > 20:
            history.pop(0)

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def port_stats_reply_handler(self, ev):
        dpid = ev.msg.datapath.id
        now  = time.time()
        self.port_stats.setdefault(dpid, {})
        self.prev_bytes.setdefault(dpid, {})
        print(f"\n[Port Stats] Switch s{dpid} — {time.strftime('%H:%M:%S')}")
        print(f"  {'Port':<10} {'RX bytes':>12} {'TX bytes':>12} {'Speed':>20}")
        print(f"  {'-'*58}")
        rows = []
        for stat in ev.msg.body:
            port_no = stat.port_no
            if port_no == 0xfffffffe:
                continue
            rx = stat.rx_bytes
            tx = stat.tx_bytes
            speed_rx = speed_tx = 0
            if port_no in self.prev_bytes[dpid]:
                prev_rx, prev_tx, prev_time = self.prev_bytes[dpid][port_no]
                dt = now - prev_time
                if dt > 0:
                    speed_rx = (rx - prev_rx) * 8 / dt
                    speed_tx = (tx - prev_tx) * 8 / dt
            self.prev_bytes[dpid][port_no] = (rx, tx, now)
            self.port_stats[dpid][port_no] = {
                'rx_bytes': rx, 'tx_bytes': tx,
                'speed_rx': speed_rx, 'speed_tx': speed_tx,
                'timestamp': now,
            }
            print(f"  port {port_no:<6} {rx:>12,} {tx:>12,}"
                  f"  ↓{speed_rx/1e6:6.2f} ↑{speed_tx/1e6:6.2f} Mbps")
            self._check_anomaly(dpid, port_no, speed_rx, speed_tx, now)
            rows.append((now, dpid, port_no, rx, tx, speed_rx, speed_tx))
        conn = sqlite3.connect(DB_PATH)
        conn.executemany('''INSERT INTO port_stats
            (timestamp,dpid,port_no,rx_bytes,tx_bytes,speed_rx,speed_tx)
            VALUES (?,?,?,?,?,?,?)''', rows)
        conn.commit()
        conn.close()

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, ev):
        dpid = ev.msg.datapath.id
        now  = time.time()
        flows = []
        rows  = []
        for stat in ev.msg.body:
            if stat.priority == 0:
                continue
            match_fields = {}
            for key, value in stat.match._fields2:
                match_fields[key] = value
            flows.append({
                'priority': stat.priority,
                'match':    match_fields,
                'packets':  stat.packet_count,
                'bytes':    stat.byte_count,
                'duration': stat.duration_sec,
            })
            rows.append((now, dpid, stat.priority,
                         stat.packet_count, stat.byte_count,
                         stat.duration_sec, str(match_fields)))
        self.flow_stats[dpid] = flows
        print(f"  [Flow Stats] Switch s{dpid}: {len(flows)} flows active")
        conn = sqlite3.connect(DB_PATH)
        conn.executemany('''INSERT INTO flow_stats
            (timestamp,dpid,priority,packets,bytes,duration,match_str)
            VALUES (?,?,?,?,?,?,?)''', rows)
        conn.commit()
        conn.close()
