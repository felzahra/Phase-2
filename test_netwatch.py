import unittest
from pathlib import Path
from unittest.mock import patch
import netwatch


class TestNetWatch(unittest.TestCase):
    def test_load_config_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            netwatch.load_config(Path("non_existent_file.json"))

    @patch("socket.create_connection")
    def test_check_tcp_port_open(self, mock_conn):
        res = netwatch.check_tcp_port("example.com", 443, 2)
        self.assertEqual(res["status"], "OPEN")
        self.assertIsNotNone(res["latency_ms"])

    @patch("socket.create_connection", side_effect=TimeoutError("Timed out"))
    def test_check_tcp_port_closed(self, mock_conn):
        res = netwatch.check_tcp_port("example.com", 9999, 1)
        self.assertEqual(res["status"], "CLOSED/FILTERED")
        self.assertIn("Timed out", res["error"])


if __name__ == "__main__":
    unittest.main()
