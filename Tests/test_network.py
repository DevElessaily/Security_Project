import os
import socket
import time
import unittest

from mitm.mitm_proxy import MITMProxy
from network.tcp_receiver import TCPReceiver
from network.tcp_sender import TCPSender
from network.udp_broadcast import UDPSender
from network.udp_receiver import UDPReceiver


def free_port(sock_type=socket.SOCK_STREAM):
    sock = socket.socket(socket.AF_INET, sock_type)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def wait_for(predicate, timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


class TestTCP(unittest.TestCase):
    def test_tcp_end_to_end(self):
        port = free_port()
        received = []
        statuses = []
        receiver = TCPReceiver(
            host="127.0.0.1", port=port, rsa_bits=512,
            on_audio=received.append, on_status=statuses.append,
        )
        sender = TCPSender(host="127.0.0.1", port=port, on_status=statuses.append)
        self.addCleanup(sender.stop)
        self.addCleanup(receiver.stop)

        receiver.start()
        self.assertTrue(
            wait_for(lambda: any("listening on" in s for s in statuses)),
            statuses,
        )

        sender.start()
        payload = os.urandom(2048)
        sender.enqueue(payload)
        self.assertTrue(wait_for(lambda: bool(received)), statuses)
        self.assertEqual(received[0], payload)
        self.assertTrue(any("HMAC" in s or "session established" in s for s in statuses))

    def test_tcp_receiver_survives_client_disconnect(self):
        port = free_port()
        statuses = []
        receiver = TCPReceiver(
            host="127.0.0.1", port=port, rsa_bits=512,
            on_audio=lambda _b: None, on_status=statuses.append,
        )
        sender = TCPSender(host="127.0.0.1", port=port, on_status=statuses.append)
        self.addCleanup(sender.stop)
        self.addCleanup(receiver.stop)

        receiver.start()
        self.assertTrue(wait_for(lambda: any("listening on" in s for s in statuses)))
        sender.start()
        sender.enqueue(b"one frame")
        self.assertTrue(wait_for(lambda: any("session established" in s for s in statuses)))
        sender.stop()
        self.assertTrue(
            wait_for(lambda: any("still listening" in s for s in statuses)),
            statuses,
        )


class TestUDP(unittest.TestCase):
    def test_udp_end_to_end(self):
        port = free_port(socket.SOCK_DGRAM)
        received = []
        statuses = []
        receiver = UDPReceiver(
            host="127.0.0.1", port=port, passphrase="udp-secret",
            on_audio=received.append, on_status=statuses.append,
        )
        sender = UDPSender(
            broadcast_addr="127.0.0.1", port=port, passphrase="udp-secret",
            on_status=statuses.append,
        )
        self.addCleanup(sender.stop)
        self.addCleanup(receiver.stop)

        receiver.start()
        self.assertTrue(wait_for(lambda: any("listening" in s for s in statuses)))
        sender.start()
        payload = os.urandom(1024)
        for _ in range(3):
            sender.enqueue(payload)
            time.sleep(0.05)
        self.assertTrue(wait_for(lambda: bool(received)), statuses)
        self.assertEqual(received[0], payload)


class TestMITM(unittest.TestCase):
    def _start_stack(self, mode, rate):
        receiver_port = free_port()
        mitm_port = free_port()
        received = []
        statuses = []
        mitm_logs = []

        receiver = TCPReceiver(
            host="127.0.0.1", port=receiver_port, rsa_bits=512,
            on_audio=received.append, on_status=statuses.append,
        )
        mitm = MITMProxy(
            listen_port=mitm_port, target_host="127.0.0.1",
            target_port=receiver_port, mode=mode, tamper_rate=rate,
            on_log=mitm_logs.append,
        )
        sender = TCPSender(
            host="127.0.0.1", port=mitm_port, on_status=statuses.append,
        )
        self.addCleanup(sender.stop)
        self.addCleanup(mitm.stop)
        self.addCleanup(receiver.stop)

        receiver.start()
        self.assertTrue(
            wait_for(lambda: any("listening on" in s for s in statuses)),
            statuses,
        )
        mitm.start()
        self.assertTrue(
            wait_for(lambda: any("MITM listening" in s for s in mitm_logs)),
            mitm_logs,
        )
        sender.start()
        self.assertTrue(
            wait_for(lambda: any("session established" in s for s in statuses)),
            statuses,
        )
        return received, statuses, mitm_logs, sender

    def test_mitm_passive_relays_audio(self):
        received, statuses, mitm_logs, sender = self._start_stack("passive", 0.0)
        payload = os.urandom(2048)
        sender.enqueue(payload)
        self.assertTrue(wait_for(lambda: bool(received)), statuses)
        self.assertEqual(received[0], payload)
        self.assertTrue(any("relay frame" in log for log in mitm_logs), mitm_logs)

    def test_mitm_active_tamper_is_detected(self):
        received, statuses, mitm_logs, sender = self._start_stack("active", 1.0)
        for _ in range(5):
            sender.enqueue(os.urandom(2048))
            time.sleep(0.05)
        self.assertTrue(
            wait_for(lambda: any("HMAC verification failed" in s for s in statuses)),
            statuses,
        )
        self.assertFalse(received)
        self.assertTrue(any("TAMPERED" in log for log in mitm_logs), mitm_logs)

    def test_mitm_drop_mode_does_not_crash(self):
        received, statuses, mitm_logs, sender = self._start_stack("drop", 1.0)
        for _ in range(3):
            sender.enqueue(os.urandom(1024))
            time.sleep(0.05)
        self.assertTrue(
            wait_for(lambda: any("DROPPED" in log for log in mitm_logs)),
            mitm_logs,
        )
        self.assertFalse(received)


if __name__ == "__main__":
    unittest.main()
