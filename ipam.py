"""A local IPv4 inventory: declare networks, allocate and reserve addresses, and audit changes."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import ipaddress
import json
import re
import sqlite3
import sys

SCHEMA = """
CREATE TABLE IF NOT EXISTS network (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL COLLATE NOCASE UNIQUE,
    cidr TEXT NOT NULL UNIQUE, start INTEGER NOT NULL, end INTEGER NOT NULL,
    first INTEGER NOT NULL, last INTEGER NOT NULL CHECK(last >= first)
);
CREATE TABLE IF NOT EXISTS allocation (
    ip INTEGER PRIMARY KEY, network_id INTEGER NOT NULL REFERENCES network(id),
    kind TEXT NOT NULL CHECK(kind IN ('assigned', 'reserved', 'gateway')),
    label TEXT NOT NULL CHECK(length(label) > 0)
);
CREATE INDEX IF NOT EXISTS by_network ON allocation(network_id, ip);
CREATE TABLE IF NOT EXISTS event (
    id INTEGER PRIMARY KEY, created TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    operation TEXT NOT NULL, network TEXT NOT NULL, subject TEXT NOT NULL, label TEXT NOT NULL
);
"""


class InventoryError(ValueError):
    pass


def address(value) -> str:
    return str(ipaddress.IPv4Address(value))


def usable(net) -> tuple[int, int]:
    start, end = int(net.network_address), int(net.broadcast_address)
    return (start + 1, end - 1) if net.prefixlen <= 30 else (start, end)


def clean_label(value: str) -> str:
    value = value.strip()
    if not value or len(value) > 160 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise InventoryError("a label must be 1–160 printable characters")
    return value


class Inventory:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path, timeout=10, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        try:
            self.db.executescript(SCHEMA)
        except sqlite3.Error:
            self.db.close()
            raise

    @contextmanager
    def write(self):
        # Serialize writers before checking for a free IP or overlapping CIDR.
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def event(self, operation: str, network: str, subject: str, label: str):
        self.db.execute(
            "INSERT INTO event(operation, network, subject, label) VALUES(?,?,?,?)",
            (operation, network, subject, label),
        )

    def add_network(self, name, cidr, gateway=None):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}", name):
            raise InventoryError("network name must contain 1–32 letters, digits, hyphens, or underscores")
        if "/" not in cidr:
            raise InventoryError("include an IPv4 prefix (for example /24)")
        net = ipaddress.IPv4Network(cidr, strict=True)
        start, end = int(net.network_address), int(net.broadcast_address)
        first, last = usable(net)
        gateway_number = int(ipaddress.IPv4Address(gateway)) if gateway else None
        if gateway_number is not None and not first <= gateway_number <= last:
            raise InventoryError("gateway must be a usable IP in this network")
        with self.write():
            if self.db.execute("SELECT 1 FROM network WHERE name = ?", (name,)).fetchone():
                raise InventoryError("network name already exists")
            overlap = self.db.execute(
                "SELECT name,cidr FROM network WHERE start <= ? AND end >= ? LIMIT 1", (end, start),
            ).fetchone()
            if overlap:
                raise InventoryError(f"overlaps {overlap['name']} ({overlap['cidr']})")
            network_id = self.db.execute(
                "INSERT INTO network(name,cidr,start,end,first,last) VALUES(?,?,?,?,?,?)",
                (name, str(net), start, end, first, last),
            ).lastrowid
            self.event("add-network", name, str(net), "")
            if gateway_number is not None:
                self.db.execute(
                    "INSERT INTO allocation(ip,network_id,kind,label) VALUES (?,?,'gateway','gateway')",
                    (gateway_number, network_id),
                )
                self.event("set-gateway", name, address(gateway_number), "gateway")
        return {"name": name, "cidr": str(net), "gateway": gateway}

    def get_network(self, name):
        net = self.db.execute("SELECT * FROM network WHERE name = ?", (name,)).fetchone()
        if net is None:
            raise InventoryError(f"unknown network {name!r}")
        return net

    def entries(self, net):
        return self.db.execute(
            "SELECT ip, kind, label FROM allocation WHERE network_id = ? ORDER BY ip",
            (net["id"],),
        )

    def networks(self):
        return [dict(row) for row in self.db.execute("""
        SELECT name, cidr, last - first + 1 AS capacity, COUNT(ip) AS occupied,
               last - first + 1 - COUNT(ip) AS free
        FROM network LEFT JOIN allocation ON allocation.network_id = network.id
        GROUP BY network.id ORDER BY network.start
        """)]

    def list_entries(self, network):
        net = self.get_network(network)
        return [{**dict(row), "ip": address(row["ip"])} for row in self.entries(net)]

    def next_ip(self, net):
        candidate = net["first"]
        for row in self.entries(net):
            if row["ip"] != candidate:
                break
            candidate += 1
        if candidate > net["last"]:
            raise InventoryError(f"{net['name']} has no free addresses")
        return candidate

    def assign(self, name, label, desired=None, kind="assigned"):
        label = clean_label(label)
        wanted = int(ipaddress.IPv4Address(desired)) if desired is not None else None
        with self.write():
            net = self.get_network(name)
            ip = self.next_ip(net) if wanted is None else wanted
            if not net["first"] <= ip <= net["last"]:
                raise InventoryError("address is not a usable IP in this network")
            existing = self.db.execute("SELECT kind,label FROM allocation WHERE ip = ?", (ip,)).fetchone()
            if existing is not None:
                raise InventoryError(f"{address(ip)} is already {existing['kind']} ({existing['label']})")
            self.db.execute(
                "INSERT INTO allocation(ip,network_id,kind,label) VALUES (?,?,?,?)", (ip, net["id"], kind, label),
            )
            event_kind = "reserve" if kind == "reserved" else "allocate"
            self.event(event_kind, net["name"], address(ip), label)
        return {"ip": address(ip), "kind": kind, "label": label, "network": net["name"]}

    def release(self, name, ip_text, unreserve=False):
        ip = int(ipaddress.IPv4Address(ip_text))
        required = "reserved" if unreserve else "assigned"
        with self.write():
            net = self.get_network(name)
            row = self.db.execute(
                "SELECT kind,label FROM allocation WHERE ip = ? AND network_id = ?", (ip, net["id"]),
            ).fetchone()
            if row is None:
                raise InventoryError("address has no allocation or reservation in that network")
            if row["kind"] != required:
                raise InventoryError(f"cannot release a {row['kind']} address with this command")
            self.db.execute("DELETE FROM allocation WHERE ip = ?", (ip,))
            self.event("unreserve" if unreserve else "release", net["name"], address(ip), row["label"])
        return {"released": address(ip), "network": net["name"]}

    def history(self, limit):
        if not 1 <= limit <= 1000:
            raise InventoryError("history limit must be 1–1,000")
        return [dict(row) for row in self.db.execute(
            "SELECT created,operation,network,subject,label FROM event ORDER BY id DESC LIMIT ?", (limit,),
        )]


def show(value, json_enabled):
    if json_enabled:
        print(json.dumps(value, ensure_ascii=False))
        return
    rows = value if isinstance(value, list) else [value]
    if not rows:
        print("No records.")
        return
    for row in rows:
        print("  ".join(f"{key}={val}" for key, val in row.items() if val is not None))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default="inventory.sqlite3", help="SQLite file path")
    parser.add_argument("--json", action="store_true", help="output JSON")
    cmds = parser.add_subparsers(dest="command", required=True)
    cmd = cmds.add_parser("add-network", help="declare one non-overlapping CIDR")
    cmd.add_argument("name")
    cmd.add_argument("cidr")
    cmd.add_argument("--gateway")
    cmds.add_parser("networks", help="show registered networks and available capacity")
    cmd = cmds.add_parser("list", help="list addresses used in one network")
    cmd.add_argument("network")
    cmd = cmds.add_parser("allocate", help="assign an IP to a device")
    cmd.add_argument("network")
    cmd.add_argument("device")
    cmd.add_argument("--ip")
    cmd = cmds.add_parser("reserve", help="keep one IP out of automatic allocation")
    cmd.add_argument("network")
    cmd.add_argument("ip")
    cmd.add_argument("purpose")
    for name in ("release", "unreserve"):
        cmd = cmds.add_parser(name)
        cmd.add_argument("network")
        cmd.add_argument("ip")
    cmd = cmds.add_parser("history", help="show recent inventory changes")
    cmd.add_argument("--limit", type=int, default=20)
    args = parser.parse_args(argv)
    app = None
    try:
        app = Inventory(args.db)
        command = args.command
        if command == "add-network":
            result = app.add_network(args.name, args.cidr, args.gateway)
        elif command == "networks":
            result = app.networks()
        elif command == "list":
            result = app.list_entries(args.network)
        elif command == "allocate":
            result = app.assign(args.network, args.device, args.ip)
        elif command == "reserve":
            result = app.assign(args.network, args.purpose, args.ip, "reserved")
        elif command in ("release", "unreserve"):
            result = app.release(args.network, args.ip, command == "unreserve")
        else:
            result = app.history(args.limit)
        show(result, args.json)
    except (ValueError, sqlite3.Error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        if app is not None:
            app.db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
