"""ClientHello Post-Quantum Group Stripping Proxy for Controlled Downgrade Research."""
import socket
import threading
from typing import Dict, Any, Tuple, Optional

# Standardized and draft PQ KEM group codepoints
# 0x11eb: SecP256r1MLKEM768, 0x11ec: X25519MLKEM768, 0x11ed: SecP384r1MLKEM1024, 0x11ee: X448MLKEM1024
# 0x0200: ML-KEM-512, 0x0201: ML-KEM-768, 0x0202: ML-KEM-1024, 0x6399: x25519_kyber768
PQ_GROUP_IDS = {0x11EB, 0x11EC, 0x11ED, 0x11EE, 0x0200, 0x0201, 0x0202, 0x6399}


def recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < n:
        part = sock.recv(n - len(chunks))
        if not part:
            raise ConnectionError("Peer closed during TLS record receipt")
        chunks.extend(part)
    return bytes(chunks)


def read_tls_record(sock: socket.socket) -> bytes:
    header = recv_exact(sock, 5)
    size = int.from_bytes(header[3:5], "big")
    if size > 18432:
        raise ValueError("Oversized TLS record")
    return header + recv_exact(sock, size)


def strip_pq_groups(record: bytes) -> Tuple[bytes, int]:
    """
    Remove known PQ group entries from one complete ClientHello record.
    Recalculates extension vectors, handshake message length, and TLS record length.
    """
    if len(record) < 9 or record[0] != 22 or record[5] != 1:
        raise ValueError("Expected an unfragmented TLS ClientHello record")
    hs_len = int.from_bytes(record[6:9], "big")
    if hs_len != len(record) - 9:
        raise ValueError("ClientHello is not contained in one TLS record")
    body = record[9:]
    i = 34
    if i >= len(body):
        raise ValueError("Short ClientHello header")
    sid_len = body[i]
    i += 1 + sid_len
    if i + 2 > len(body):
        raise ValueError("Short cipher-suite vector")
    ciphers_len = int.from_bytes(body[i:i+2], "big")
    i += 2 + ciphers_len
    if i >= len(body):
        raise ValueError("Short compression vector")
    comp_len = body[i]
    i += 1 + comp_len
    if i + 2 > len(body):
        raise ValueError("Missing extensions header")
    ext_total = int.from_bytes(body[i:i+2], "big")
    ext_start = i + 2
    ext_end = ext_start + ext_total
    if ext_end != len(body):
        raise ValueError("Invalid ClientHello extensions length")

    out_exts = bytearray()
    cursor = ext_start
    removed_count = 0

    while cursor < ext_end:
        if cursor + 4 > ext_end:
            raise ValueError("Truncated extension header")
        kind = int.from_bytes(body[cursor:cursor+2], "big")
        length = int.from_bytes(body[cursor+2:cursor+4], "big")
        data = body[cursor+4:cursor+4+length]
        if len(data) != length:
            raise ValueError("Truncated extension body")

        # Extension 10: supported_groups
        if kind == 10 and len(data) >= 2:
            vec_len = int.from_bytes(data[:2], "big")
            groups = data[2:2+vec_len]
            keep = bytearray()
            for j in range(0, len(groups), 2):
                group = int.from_bytes(groups[j:j+2], "big")
                if group in PQ_GROUP_IDS:
                    removed_count += 1
                else:
                    keep.extend(groups[j:j+2])
            keep = bytes(keep)
            data = len(keep).to_bytes(2, "big") + keep

        # Extension 51: key_share
        elif kind == 51 and len(data) >= 2:
            vec_len = int.from_bytes(data[:2], "big")
            entries = data[2:2+vec_len]
            keep = bytearray()
            j = 0
            while j + 4 <= len(entries):
                group = int.from_bytes(entries[j:j+2], "big")
                key_len = int.from_bytes(entries[j+2:j+4], "big")
                end = j + 4 + key_len
                if end > len(entries):
                    raise ValueError("Truncated key_share entry")
                if group in PQ_GROUP_IDS:
                    removed_count += 1
                else:
                    keep.extend(entries[j:end])
                j = end
            data = len(keep).to_bytes(2, "big") + keep

        out_exts.extend(kind.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data)
        cursor += 4 + length

    new_body = body[:i] + len(out_exts).to_bytes(2, "big") + out_exts
    new_hs = b"\x01" + len(new_body).to_bytes(3, "big") + new_body
    return record[:3] + len(new_hs).to_bytes(2, "big") + new_hs, removed_count


class StripProxy:
    """Local loopback proxy that modifies ClientHello in-transit to test downgrade resistance."""
    def __init__(self, target: str, port: int):
        self.target = target
        self.upstream_port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(10)
        self.sock.settimeout(0.25)
        self.port = self.sock.getsockname()[1]
        self.stopping = threading.Event()
        self.stats = {"clienthellos_seen": 0, "pq_entries_removed": 0, "parse_errors": 0}
        self.stats_lock = threading.Lock()
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self.thread.start()

    def close(self):
        self.stopping.set()
        try:
            self.sock.close()
        except OSError:
            pass
        if self.thread.is_alive():
            self.thread.join(timeout=1.0)

    @staticmethod
    def _pipe(src: socket.socket, dst: socket.socket):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def _handle(self, client: socket.socket):
        upstream = None
        try:
            client.settimeout(5.0)
            hello = read_tls_record(client)
            modified, removed = strip_pq_groups(hello)
            with self.stats_lock:
                self.stats["clienthellos_seen"] += 1
                self.stats["pq_entries_removed"] += removed

            upstream = socket.create_connection((self.target, self.upstream_port), timeout=5.0)
            upstream.settimeout(None)
            client.settimeout(None)
            upstream.sendall(modified)

            reverse = threading.Thread(target=self._pipe, args=(upstream, client), daemon=True)
            reverse.start()
            self._pipe(client, upstream)
            reverse.join(timeout=5.0)
        except (OSError, ValueError, ConnectionError):
            with self.stats_lock:
                self.stats["parse_errors"] += 1
        finally:
            for conn in (client, upstream):
                if conn:
                    try:
                        conn.close()
                    except OSError:
                        pass

    def _serve(self):
        while not self.stopping.is_set():
            try:
                client, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()
