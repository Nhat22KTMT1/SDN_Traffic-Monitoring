from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.link import TCLink

class SDNTopo(Topo):
    def build(self):
        s1 = self.addSwitch('s1', protocols='OpenFlow13')
        s2 = self.addSwitch('s2', protocols='OpenFlow13')
        s3 = self.addSwitch('s3', protocols='OpenFlow13')

        self.addLink(s1, s2, bw=100, delay='2ms')
        self.addLink(s2, s3, bw=100, delay='2ms')

        for i, (host, sw) in enumerate([
            ('h1', s1), ('h2', s1), ('h3', s1),
            ('h4', s2), ('h5', s2),
            ('h6', s3), ('h7', s3), ('h8', s3),
        ], 1):
            h = self.addHost(host,
                             ip=f'10.0.0.{i}/24',
                             mac=f'00:00:00:00:00:0{i}')
            self.addLink(h, sw, bw=50)


def run():
    setLogLevel('info')
    topo = SDNTopo()
    net = Mininet(
        topo=topo,
        controller=RemoteController('c0', ip='127.0.0.1', port=6653),
        switch=OVSSwitch,
        link=TCLink,
        autoSetMacs=False
    )

    # Fix quantum warning: tăng r2q lên 100
    for sw in net.switches:
        sw.cmd('tc qdisc add dev {} root handle 1: htb r2q 100'.format(sw.name) )

    net.start()
    CLI(net)
    net.stop()

if __name__ == '__main__':
    run()
