from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import subprocess
import sys
import unittest

CLI = Path(__file__).with_name("ipam.py")


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.folder = TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.db = Path(self.folder.name) / "test.db"

    def cli(self, *args, ok=True):
        done = subprocess.run(
            [sys.executable, str(CLI), "--db", str(self.db), "--json", *args],
            capture_output=True, text=True, timeout=15,
        )
        if ok:
            self.assertEqual(done.returncode, 0, done.stderr)
            return json.loads(done.stdout)
        self.assertEqual(done.returncode, 2)
        self.assertEqual(done.stdout, "")
        return done.stderr

    def test_inventory_reuses_lowest_free_without_releasing_gateway(self):
        self.cli("add-network", "lab", "192.0.2.0/29", "--gateway", "192.0.2.1")
        self.cli("reserve", "LAB", "192.0.2.2", "spare access point")
        first = self.cli("allocate", "lab", "laptop")
        self.assertEqual(first["ip"], "192.0.2.3")
        self.assertIn("cannot release a gateway", self.cli("release", "lab", "192.0.2.1", ok=False))
        self.cli("release", "lab", "192.0.2.3")
        self.assertEqual(self.cli("allocate", "lab", "desktop")["ip"], "192.0.2.3")
        self.assertEqual(self.cli("networks")[0]["free"], 3)
        events = self.cli("history")
        self.assertEqual([entry["operation"] for entry in events], [
            "allocate", "release", "allocate", "reserve", "set-gateway", "add-network",
        ])

    def test_networks_cannot_overlap_and_rejection_has_no_side_effect(self):
        self.cli("add-network", "office", "10.40.2.0/24")
        self.assertIn("overlaps office", self.cli("add-network", "lab", "10.40.2.0/26", ok=False))
        self.assertIn("already exists", self.cli("add-network", "OFFICE", "10.40.3.0/24", ok=False))
        self.assertEqual(len(self.cli("networks")), 1)
        self.assertEqual(len(self.cli("history")), 1)

    def test_explicit_allocations_exclude_broadcast_and_dups(self):
        self.cli("add-network", "lab", "192.0.2.16/28")
        for ip in ("192.0.2.16", "192.0.2.31", "192.0.2.5"):
            self.assertIn("not a usable IP", self.cli("allocate", "lab", "test", "--ip", ip, ok=False))
        self.cli("reserve", "lab", "192.0.2.17", "fixed host")
        self.assertIn("already reserved", self.cli("allocate", "lab", "test", "--ip", "192.0.2.17", ok=False))
        self.assertIn("cannot release a reserved", self.cli("release", "lab", "192.0.2.17", ok=False))
        self.cli("unreserve", "lab", "192.0.2.17")
        self.assertEqual(self.cli("list", "lab"), [])

    def test_concurrent_assignment_is_unique(self):
        self.cli("add-network", "lab", "10.40.0.0/28")
        def allocate(i):
            return self.cli("allocate", "lab", f"host-{i}")["ip"]
        with ThreadPoolExecutor(max_workers=6) as pool:
            allocated = list(pool.map(allocate, range(6)))
        self.assertEqual(set(allocated), {f"10.40.0.{i}" for i in range(1, 7)})
        self.assertEqual(len(self.cli("list", "lab")), 6)

    def test_point_to_point_uses_two_addresses_and_can_fill(self):
        self.cli("add-network", "link", "192.0.2.4/31")
        self.assertEqual(self.cli("allocate", "link", "side-a")["ip"], "192.0.2.4")
        self.assertEqual(self.cli("allocate", "link", "side-b")["ip"], "192.0.2.5")
        self.assertIn("no free addresses", self.cli("allocate", "link", "unknown", ok=False))


if __name__ == "__main__":
    unittest.main()
