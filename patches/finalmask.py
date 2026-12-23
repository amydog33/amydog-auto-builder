"""Port the UDP path synchronization from XTLS/Xray-core#7372 to v26.12.22."""

from .common import checked_rewrite, install_go_file, write_text_transaction


def patch_udp_path():
    root = "transport/internet/"
    dial = "\treturn &net.PacketConnWrapper{PacketConn: conn, Dest: addr}, nil"
    addr = "\taddr := remoteAddr.(*net.UDPAddr)"
    hop = "func (c *udpHopConn) hop() {"
    done = "\t\tgo c.recv(c.cur)\n\t}\n}"
    changes = {
        "finalmask.go": [
            ("type MaskDialer struct {", "type MaskDialer struct {\n\tUDPPath *UDPPath"),
            (dial, "\tif dialer.UDPPath != nil {\n\t\tdialer.UDPPath.PacketConn = conn\n\t\tconn = dialer.UDPPath\n\t}\n" + dial),
        ],
        "finalmask/udphop/conn.go": [
            (addr, addr + "\n\tdialer.UDPPath = &internet.UDPPath{Destination: addr}"),
            (hop, hop + "\n\tc.dialer.UDPPath.Lock()\n\tdefer c.dialer.UDPPath.Unlock()"),
            ("oldPort := c.addr.Port", "oldPort := c.addr.Port\n\toldLocal := c.cur.LocalAddr().String()"),
            (done, "\t\tgo c.recv(c.cur)\n\t}\n"
                   "\tif !oldIP.Equal(c.addr.IP) || oldPort != c.addr.Port || oldLocal != c.cur.LocalAddr().String() {\n"
                   "\t\tc.dialer.UDPPath.Generation++\n\t}\n}"),
        ],
        "finalmask/noise/config.go": [
            ("return NewConnClient(c, conn)",
             "wrapped, err := NewConnClient(c, conn)\n"
             "\tif err == nil && dialer != nil {\n\t\twrapped.(*noiseConn).path = dialer.UDPPath\n\t}\n"
             "\treturn wrapped, err"),
        ],
        "finalmask/noise/conn.go": [
            ('"github.com/xtls/xray-core/common/errors"',
             '"github.com/xtls/xray-core/common/errors"\n\t"github.com/xtls/xray-core/transport/internet"'),
            ("counter atomic.Uint32", "counter atomic.Uint32\n\tpath *internet.UDPPath\n\tgeneration uint64"),
            ("t := c.m[addr.String()]",
             "if c.path != nil {\n\t\tif c.generation != c.path.Generation {\n"
             "\t\t\tclear(c.m)\n\t\t\tc.generation = c.path.Generation\n\t\t}\n"
             "\t\taddr = c.path.Destination\n\t}\n\tt := c.m[addr.String()]"),
        ],
    }
    updates = {root + name: checked_rewrite(root + name, pairs) for name, pairs in changes.items()}
    write_text_transaction(updates)
    install_go_file("internet/zz_udp_path.go", root + "zz_udp_path.go")
    install_go_file("udphop/noise_test.go", root + "finalmask/udphop/noise_test.go")

