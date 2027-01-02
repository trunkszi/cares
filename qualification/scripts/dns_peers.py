"""Reusable loopback DNS peers: dnsmasq, pinned CoreDNS Docker, adversarial Python peer, and native responder."""
import contextlib
import socket
import struct
import subprocess
import threading
import time
import uuid
from collections import defaultdict
from pathlib import Path

import ledger
import prepare_host

LOCAL_V4 = "127.0.0.1"
LOCAL_V6 = "::1"


def has_ipv6_loopback():
    """Return True when the loopback interface supports dual-stack 127.0.0.1 + ::1 binds on a shared port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u4:
            u4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            u4.bind((LOCAL_V4, 0))
            port = u4.getsockname()[1]
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as u6, socket.socket(
                socket.AF_INET6, socket.SOCK_STREAM
            ) as t6:
                u6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                u6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                u6.bind((LOCAL_V6, port))
                t6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                t6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                t6.bind((LOCAL_V6, port))
        return True
    except OSError:
        return False


def reserve_udp_tcp_port(ipv6=False):
    """Find an unprivileged loopback port currently free on both UDP and TCP."""
    check_v6 = ipv6 and has_ipv6_loopback()
    for _ in range(32):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u4:
            u4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            u4.bind((LOCAL_V4, 0))
            port = u4.getsockname()[1]
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as t4:
                    t4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    t4.bind((LOCAL_V4, port))
                    if check_v6:
                        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as u6, socket.socket(
                            socket.AF_INET6, socket.SOCK_STREAM
                        ) as t6:
                            u6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                            u6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                            u6.bind((LOCAL_V6, port))
                            t6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                            t6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                            t6.bind((LOCAL_V6, port))
                    return port
            except OSError:
                continue
    raise RuntimeError("unable to reserve free loopback UDP/TCP port")


def _encode_qname(name):
    out = bytearray()
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def _probe_udp_dns(port, qname="a.example.test", qtype=1, host=LOCAL_V4, timeout=0.25):
    txid = 0x4242
    pkt = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + _encode_qname(qname) + struct.pack("!HH", qtype, 1)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(pkt, (host, port))
        data, _ = sock.recvfrom(2048)
        return len(data) >= 12 and struct.unpack("!H", data[:2])[0] == txid


def _wait_dns_ready(port, *, qname="a.example.test", host=LOCAL_V4, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if _probe_udp_dns(port, qname=qname, host=host):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"DNS server on {host}:{port} did not become ready within {timeout}s")


@contextlib.contextmanager
def dnsmasq_server(work_dir):
    """Run native dnsmasq on 127.0.0.1 (and ::1 when available) with deterministic loopback DNS records."""
    binary, _ = prepare_host.find_tool("dnsmasq", r"^Dnsmasq version 2\.91\b")
    v6_ok = has_ipv6_loopback()
    port = reserve_udp_tcp_port(ipv6=v6_ok)
    work = Path(work_dir)
    work.mkdir(parents=True, exist_ok=True)
    pid_file = work / f"dnsmasq-{port}.pid"
    log_path = work / f"dnsmasq-{port}.log"
    listen_args = [f"--listen-address={LOCAL_V4}"]
    if v6_ok:
        listen_args.append(f"--listen-address={LOCAL_V6}")
    cmd = [
        str(binary),
        "--no-daemon",
        "--keep-in-foreground",
        "--no-resolv",
        "--no-hosts",
        "--bind-interfaces",
        f"--port={port}",
        *listen_args,
        f"--pid-file={pid_file}",
        "--address=/a.example.test/192.0.2.10",
        "--address=/v6.example.test/2001:db8::1",
        "--txt-record=txt.example.test,dnsmasq-interop-ok",
        "--log-facility=-",
    ]
    with log_path.open("wb") as log_fh:
        proc = subprocess.Popen(
            cmd,
            env=ledger.clean_env(),
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
        )
        try:
            _wait_dns_ready(port, qname="a.example.test", host=LOCAL_V4)
            if v6_ok:
                _wait_dns_ready(port, qname="v6.example.test", host=LOCAL_V6)
            else:
                _wait_dns_ready(port, qname="v6.example.test", host=LOCAL_V4)
            yield port
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            pid_file.unlink(missing_ok=True)


def _zone_text():
    chunk_a = "A" * 220
    chunk_b = "B" * 220
    chunk_c = "C" * 220
    return "\n".join([
        "$ORIGIN example.test.",
        "$TTL 120",
        "@ IN SOA ns1.example.test. hostmaster.example.test. 2027010101 3600 600 86400 60",
        "@ IN NS ns1.example.test.",
        "ns1 IN A 192.0.2.1",
        "a IN A 192.0.2.10",
        "v6 IN AAAA 2001:db8::1",
        "v6 IN AAAA 2001:db8::2",
        "alias IN CNAME a.example.test.",
        "mx IN MX 10 mail.example.test.",
        "mail IN A 192.0.2.15",
        "_svc._tcp IN SRV 10 20 8443 a.example.test.",
        'txt IN TXT "coredns-rfc-ok"',
        f'bigtxt IN TXT "{chunk_a}" "{chunk_b}" "{chunk_c}"',
        'caa IN CAA 0 issue "ca.example.test"',
        "",
    ])


@contextlib.contextmanager
def coredns_server(work_dir, image="coredns/coredns:1.12.0", digest=""):
    """Run pinned CoreDNS Docker container on --network host and remove it on exit."""
    image_ref = image
    if digest:
        prepare_host.find_image(image, digest)
        repo = image.partition(":")[0]
        image_ref = f"{repo}@{digest}"
    port = reserve_udp_tcp_port(ipv6=False)
    conf_dir = Path(work_dir) / f"coredns-{port}"
    conf_dir.mkdir(parents=True, exist_ok=True)
    ledger.write_text(conf_dir / "db.example.test", _zone_text())
    ledger.write_text(
        conf_dir / "Corefile",
        f"example.test:{port} {{\n  bind {LOCAL_V4}\n  file /etc/coredns/db.example.test\n}}\n",
    )
    name = f"cares-qual-coredns-{uuid.uuid4().hex[:12]}"
    cmd = [
        "docker",
        "run",
        "-d",
        "--pull=never",
        "--network",
        "host",
        "--name",
        name,
        "-v",
        f"{conf_dir}:/etc/coredns:ro",
        image_ref,
        "-conf",
        "/etc/coredns/Corefile",
    ]
    try:
        subprocess.run(cmd, env=ledger.clean_env(), stdin=subprocess.DEVNULL, check=True, capture_output=True, timeout=30)
        _wait_dns_ready(port, qname="a.example.test", host=LOCAL_V4, timeout=15.0)
        yield port
    finally:
        subprocess.run(
            ["docker", "rm", "-f", name],
            env=ledger.clean_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=15,
        )


def _parse_dns_question(packet):
    if len(packet) < 12:
        return None
    txid = struct.unpack("!H", packet[:2])[0]
    off = 12
    labels = []
    while off < len(packet):
        lab = packet[off]
        if lab == 0:
            off += 1
            break
        if (lab & 0xC0) != 0 or off + 1 + lab > len(packet):
            return None
        labels.append(packet[off + 1 : off + 1 + lab].decode("ascii", errors="replace"))
        off += 1 + lab
    if off + 4 > len(packet):
        return None
    qtype, qclass = struct.unpack("!HH", packet[off : off + 4])
    return txid, ".".join(labels), packet[12:off], qtype, qclass, off + 4


def _build_simple_reply(txid, raw_qname, qtype, qclass, *, rcode=0, answers=()):
    flags = 0x8180 | (rcode & 0x0F)
    hdr = struct.pack("!HHHHHH", txid, flags, 1, len(answers), 0, 0)
    body = bytearray(hdr)
    body.extend(raw_qname)
    body.extend(struct.pack("!HH", qtype, qclass))
    for rr_type, ttl, rdata in answers:
        body.extend(b"\xc0\x0c")
        body.extend(struct.pack("!HHIH", rr_type, 1, ttl, len(rdata)))
        body.extend(rdata)
    return bytes(body)


class AdversarialDnsServer:
    """Loopback UDP+TCP fault-injection DNS peer supporting adversarial wire and resilience profiles."""

    def __init__(self, profile="adversarial"):
        self.profile = profile
        self.port = 0
        self._stop = threading.Event()
        self._udp_sock = None
        self._tcp_sock = None
        self._threads = []
        self._lock = threading.Lock()
        self._mideof_seen = 0
        self._seen_counts = defaultdict(int)

    def __enter__(self):
        self.port = reserve_udp_tcp_port(ipv6=False)
        self._udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._udp_sock.bind((LOCAL_V4, self.port))
        self._udp_sock.settimeout(0.1)

        self._tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._tcp_sock.bind((LOCAL_V4, self.port))
        self._tcp_sock.listen(32)
        self._tcp_sock.settimeout(0.1)

        t_udp = threading.Thread(target=self._serve_udp, daemon=True)
        t_tcp = threading.Thread(target=self._serve_tcp, daemon=True)
        self._threads = [t_udp, t_tcp]
        for t in self._threads:
            t.start()
        return self

    def __exit__(self, *_):
        self._stop.set()
        for sock in (self._udp_sock, self._tcp_sock):
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.close()
        for t in self._threads:
            t.join(timeout=2.0)

    def _bump(self, key):
        with self._lock:
            self._seen_counts[key] += 1
            return self._seen_counts[key]

    def query_count(self, qname, qtype):
        with self._lock:
            return self._seen_counts.get((qname.lower().rstrip("."), qtype), 0)

    def _reply_for(self, packet, is_tcp):
        parsed = _parse_dns_question(packet)
        if parsed is None:
            return []
        txid, qname, raw_qname, qtype, qclass, _ = parsed
        lower = qname.lower()
        hit = self._bump((lower, qtype))

        if self.profile == "blackhole":
            return []
        if self.profile == "refused":
            return [_build_simple_reply(txid, raw_qname, qtype, qclass, rcode=5)]
        if self.profile == "servfail":
            return [_build_simple_reply(txid, raw_qname, qtype, qclass, rcode=2)]
        if self.profile == "servfail_then_ok":
            if hit == 1:
                return [_build_simple_reply(txid, raw_qname, qtype, qclass, rcode=2)]
            return [_build_simple_reply(txid, raw_qname, qtype, qclass, answers=[(1, 60, bytes([192, 0, 2, 55]))])]
        if self.profile == "nxdomain":
            return [_build_simple_reply(txid, raw_qname, qtype, qclass, rcode=3)]
        if self.profile == "v4_servfail_v6_ok":
            if qtype == 1:
                return [_build_simple_reply(txid, raw_qname, qtype, qclass, rcode=2)]
            if qtype == 28:
                addr = "2001:db8::99" if hit == 1 else "2001:db8::9a"
                return [_build_simple_reply(txid, raw_qname, qtype, qclass, answers=[(28, 60, socket.inet_pton(socket.AF_INET6, addr))])]
            return [_build_simple_reply(txid, raw_qname, qtype, qclass)]
        if self.profile == "v4_nxdomain_v6_ok":
            if qtype == 1:
                return [_build_simple_reply(txid, raw_qname, qtype, qclass, rcode=3)]
            if qtype == 28:
                addr = "2001:db8::98" if hit == 1 else "2001:db8::9b"
                return [_build_simple_reply(txid, raw_qname, qtype, qclass, answers=[(28, 60, socket.inet_pton(socket.AF_INET6, addr))])]
            return [_build_simple_reply(txid, raw_qname, qtype, qclass)]

        if lower == "txid-spoof.adv.test":
            spoof = _build_simple_reply(txid ^ 0x5555, raw_qname, qtype, qclass, answers=[(1, 60, bytes([198, 51, 100, 1]))])
            real = _build_simple_reply(txid, raw_qname, qtype, qclass, answers=[(1, 60, bytes([192, 0, 2, 10]))])
            return [spoof, real]
        if lower == "spoof-only.adv.test":
            wrong_txid = _build_simple_reply(txid ^ 0x5555, raw_qname, qtype, qclass, answers=[(1, 60, bytes([198, 51, 100, 1]))])
            wrong_qname = _build_simple_reply(txid, _encode_qname("evil.adv.test"), qtype, qclass, answers=[(1, 60, bytes([198, 51, 100, 2]))])
            return [wrong_txid, wrong_qname]
        if lower == "txid-spoof-mutant.adv.test":
            return [_build_simple_reply(txid, raw_qname, qtype, qclass, answers=[(1, 60, bytes([198, 51, 100, 1]))])]
        if lower == "qname-spoof.adv.test":
            spoof = _build_simple_reply(txid, _encode_qname("evil.adv.test"), qtype, qclass, answers=[(1, 60, bytes([198, 51, 100, 2]))])
            real = _build_simple_reply(txid, raw_qname, qtype, qclass, answers=[(1, 60, bytes([192, 0, 2, 10]))])
            return [spoof, real]
        if lower == "qname-spoof-mutant.adv.test":
            return [_build_simple_reply(txid, raw_qname, qtype, qclass, answers=[(1, 60, bytes([198, 51, 100, 2]))])]
        if lower == "frag1b.adv.test":
            return [_build_simple_reply(txid, raw_qname, qtype, qclass, answers=[(1, 60, bytes([192, 0, 2, 11]))])]
        if lower == "mideof.adv.test":
            return [_build_simple_reply(txid, raw_qname, qtype, qclass, answers=[(1, 60, bytes([192, 0, 2, 12]))])]
        if lower == "comploop.adv.test":
            # Exact self-referential pointer loop pointing directly at the answer RR owner name offset.
            ptr_off = 12 + len(raw_qname) + 4
            hdr = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
            bad_rr = struct.pack("!H", 0xC000 | ptr_off) + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 1])
            return [hdr + raw_qname + struct.pack("!HH", qtype, qclass) + bad_rr]
        if lower == "dnssec.adv.test":
            rrsig = struct.pack("!HBBIIIH", 1, 13, 3, 300, 1900000000, 1700000000, 12345) + _encode_qname("adv.test") + (b"\xaa" * 64)
            nsec = _encode_qname("z.adv.test") + bytes([0, 6, 0x40, 0, 0, 0, 0, 3])
            dnskey = struct.pack("!HBB", 257, 3, 13) + (b"\x55" * 64)
            return [_build_simple_reply(txid, raw_qname, qtype, qclass, answers=[
                (1, 300, bytes([192, 0, 2, 99])),
                (46, 300, rrsig),
                (47, 300, nsec),
                (48, 3600, dnskey),
            ])]
        if lower == "caa-semicolon.adv.test":
            rdata = bytes([0, 5]) + b"issue;"
            return [_build_simple_reply(txid, raw_qname, qtype, qclass, answers=[(257, 300, rdata)])]
        if lower == "caa-empty.adv.test":
            rdata = bytes([0, 5]) + b"issue"
            return [_build_simple_reply(txid, raw_qname, qtype, qclass, answers=[(257, 300, rdata)])]
        if lower == "mixed.adv.test":
            if qname != "MiXeD.AdV.TeSt":
                return [_build_simple_reply(txid, raw_qname, qtype, qclass, rcode=1)]
            return [_build_simple_reply(txid, raw_qname, qtype, qclass, answers=[(1, 60, bytes([192, 0, 2, 20]))])]
        return [_build_simple_reply(txid, raw_qname, qtype, qclass, answers=[(1, 60, bytes([192, 0, 2, 42]))])]

    def _serve_udp(self):
        while not self._stop.is_set():
            try:
                data, peer = self._udp_sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            replies = self._reply_for(data, False)
            for idx, reply in enumerate(replies):
                if idx > 0:
                    time.sleep(0.02)
                with contextlib.suppress(OSError):
                    self._udp_sock.sendto(reply, peer)

    def _handle_tcp_client(self, conn):
        with conn:
            conn.settimeout(2.0)
            while not self._stop.is_set():
                try:
                    hdr = conn.recv(2)
                    if len(hdr) < 2:
                        break
                    qlen = struct.unpack("!H", hdr)[0]
                    buf = bytearray()
                    while len(buf) < qlen:
                        chunk = conn.recv(qlen - len(buf))
                        if not chunk:
                            return
                        buf.extend(chunk)
                except OSError:
                    break
                parsed = _parse_dns_question(bytes(buf))
                lower = parsed[1].lower() if parsed else ""
                replies = self._reply_for(bytes(buf), True)
                if not replies:
                    break
                frame = struct.pack("!H", len(replies[0])) + replies[0]
                if lower == "mideof.adv.test":
                    with self._lock:
                        first_eof = self._mideof_seen == 0
                        if first_eof:
                            self._mideof_seen += 1
                    if first_eof:
                        with contextlib.suppress(OSError):
                            conn.sendall(frame[: max(3, len(frame) // 2)])
                        break
                if lower == "frag1b.adv.test":
                    for i in range(len(frame)):
                        conn.sendall(frame[i : i + 1])
                        time.sleep(0.001)
                else:
                    conn.sendall(frame)

    def _serve_tcp(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._tcp_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_tcp_client, args=(conn,), daemon=True)
            t.start()


@contextlib.contextmanager
def fast_dns_responder(binary, mode="normal", port=0, work_dir=None):
    """Run native zero-alloc fast_dns_responder and yield its bound loopback port."""
    log_fh = None
    stderr_target = subprocess.DEVNULL
    if work_dir is not None:
        log_path = Path(work_dir) / f"fast-dns-{mode}-{uuid.uuid4().hex[:6]}.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_fh = log_path.open("wb")
        stderr_target = log_fh
    try:
        proc = subprocess.Popen(
            [str(binary), "--port", str(port), "--mode", mode],
            env=ledger.clean_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=stderr_target,
            text=True,
        )
        try:
            line = proc.stdout.readline().strip()
            if not line.startswith("READY "):
                raise RuntimeError(f"fast_dns_responder failed to start: {line!r}")
            bound_port = int(line.split()[1])
            yield bound_port
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            if proc.stdout is not None:
                proc.stdout.close()
    finally:
        if log_fh is not None:
            log_fh.close()
