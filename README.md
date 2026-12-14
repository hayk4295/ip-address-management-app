# IP Address Management App

Keep track of what you assigned and why. This is a local IPv4 inventory backed by SQLite, not a scanner or a DHCP server. It requires Python 3.10+ and no packages.

```sh
python ipam.py --db lab.sqlite3 add-network office 10.40.0.0/29 --gateway 10.40.0.1
python ipam.py --db lab.sqlite3 reserve office 10.40.0.2 "spare access point"
python ipam.py --db lab.sqlite3 allocate office desk-01
python ipam.py --db lab.sqlite3 list office
python ipam.py --db lab.sqlite3 networks
python ipam.py --db lab.sqlite3 history
```

The gateway and spare address are occupied, so the first assignment is `10.40.0.3`. Use `allocate office desk-01 --ip 10.40.0.4` to request a particular address. `release office 10.40.0.3` frees an assignment, and `unreserve` removes an ordinary reservation. Neither command can clear a gateway. Start with a different database for a different lab; the app does not remove entire networks. Put `--json` before any command for structured output.

The inventory rejects overlapping networks and duplicate IPs. SQLite serializes writes, so two app instances allocating at the same time cannot both claim the same address. It does not check whether an unrecorded device is using a free address.

**Try it:** Create a /31 link, allocate one IP to each endpoint, then try a third device. Check that the rejected command does not appear in the history.

```sh
python -m unittest discover -v
```
