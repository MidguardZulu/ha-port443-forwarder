"""IoT Firewall: keeps the IoT WiFi offline and opens it per device.

The access point app should keep its own internet switch OFF. Then everything is
closed by default and this app only opens small holes. If it stops, they close.
"""
import ipaddress
import json
import os
import re
import signal
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OPTIONS = os.environ.get("OPTIONS", "/data/options.json")
STATE = os.environ.get("STATE", "/data/state.json")
BIND = os.environ.get("BIND", "172.30.32.1")  # internal Home Assistant network
PORT = int(os.environ.get("PORT", "8471"))
PROXY = os.environ.get("PROXY", "172.30.32.2")  # only Home Assistant may open the page
CHECK = float(os.environ.get("CHECK", "5"))
HERE = os.path.dirname(os.path.abspath(__file__))

CHAIN = "IOT-FW"
MAC = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
# Never reachable from the IoT WiFi, not even for allowed devices
PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
           "169.254.0.0/16", "224.0.0.0/4"]


def log(text):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), text, flush=True)


def run(*cmd, data=None, check=True):
    res = subprocess.run(cmd, input=data, capture_output=True, text=True, timeout=20)
    if check and res.returncode:
        raise RuntimeError(f"{' '.join(cmd)}: {res.stderr.strip()}")
    return res


def ipt(*args, check=True):
    return run("iptables-nft", "-w", "5", *args, check=check)


class Firewall:
    def __init__(self):
        with open(OPTIONS) as f:
            opt = json.load(f)
        self.iface = opt["iot_interface"]
        self.net = ipaddress.ip_network(opt["iot_subnet"])
        self.ntp = opt["allow_internet_time"]
        self.lock = threading.RLock()
        self.devices = {}   # mac -> {name, allow, first_seen, ip}
        self.until = {}     # mac -> end of a temporary permission (not kept over a restart)
        self.present = {}   # mac -> ip, from the Pi's neighbour table
        self.applied = None
        self.wan = None
        self.ap_open = False
        try:
            with open(STATE) as f:
                self.devices = json.load(f)
        except FileNotFoundError:
            pass
        except ValueError:
            log("Saved device list is damaged, starting with nobody allowed")

    # ---------- devices ----------
    def save(self):
        tmp = STATE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.devices, f, indent=1)
        os.replace(tmp, STATE)

    def scan(self):
        rows = json.loads(run("ip", "-j", "-4", "neigh", "show", "dev", self.iface,
                              check=False).stdout or "[]")
        found, changed = {}, False
        for row in rows:
            mac = row.get("lladdr", "").lower()
            if (not MAC.match(mac) or ipaddress.ip_address(row["dst"]) not in self.net
                    or {"FAILED", "INCOMPLETE"} & set(row.get("state", []))):
                continue
            # a device that changed its address has an old entry too: prefer the live one
            if mac not in found or "REACHABLE" in row.get("state", []):
                found[mac] = row["dst"]
        for mac, ip in found.items():
            dev = self.devices.get(mac)
            if dev is None:
                self.devices[mac] = {"name": "", "allow": False,
                                     "first_seen": int(time.time()), "ip": ip}
                log(f"New device {mac} ({ip}), internet blocked")
                changed = True
            elif dev["ip"] != ip:
                dev["ip"] = ip
                changed = True
        self.present = found
        if changed:
            self.save()

    def allowed(self, mac):
        return self.devices[mac]["allow"] or self.until.get(mac, 0) > time.time()

    def label(self, mac):
        return self.devices[mac]["name"] or mac

    # ---------- rules ----------
    def chain(self):
        rules = ["-m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j ACCEPT"]
        # Apps in containers (published ports on the Pi): Docker's own rules decide
        rules.append(f"! -o {self.wan} -m conntrack --ctstate DNAT -j RETURN")
        rules += [f"-d {net} -j DROP" for net in PRIVATE]
        if self.ntp:
            rules.append(f"-o {self.wan} -p udp --dport 123 -j ACCEPT")
        rules += [f"-s {ip}/32 -o {self.wan} -j ACCEPT"
                  for mac, ip in sorted(self.present.items()) if self.allowed(mac)]
        return rules + ["-j DROP"]

    def apply(self):
        """Bring the rules in line with the device list. Replaces the chain in one step."""
        route = run("ip", "-j", "-4", "route", "show", "default").stdout
        routes = sorted(json.loads(route or "[]"), key=lambda r: r.get("metric", 0))
        if not routes:
            return  # no uplink yet, everything stays closed
        wan = routes[0]["dev"]
        if self.wan and wan != self.wan:
            self.close()
        self.wan = wan
        rules = self.chain()
        current = ipt("-S", CHAIN, check=False)
        if self.applied != (rules, current.stdout):
            if self.applied and self.applied[0] == rules:
                log("Rules were changed by something else, setting them again")
            lines = ["*filter", f":{CHAIN} - [0:0]"]
            lines += [f"-A {CHAIN} {r}" for r in rules] + ["COMMIT", ""]
            run("iptables-nft-restore", "-w", "5", "--noflush", data="\n".join(lines))
            self.applied = (rules, ipt("-S", CHAIN).stdout)
        self.hook()

    def back(self):
        return ["-i", self.wan, "-o", self.iface, "-m", "conntrack", "--ctstate",
                "ESTABLISHED,RELATED", "-m", "comment", "--comment", "iot-fw", "-j", "ACCEPT"]

    def nat(self):
        return ["-s", str(self.net), "-o", self.wan, "-m", "comment", "--comment", "iot-fw",
                "-j", "MASQUERADE"]

    def hook(self):
        """Our chain has to be the very first rule for traffic that is passed on."""
        rules = [r for r in ipt("-S", "FORWARD").stdout.splitlines() if r.startswith("-A")]
        self.ap_open = any("ap-addon-inet" in r for r in rules)
        mine = [n for n, r in enumerate(rules, 1) if r == f"-A FORWARD -i {self.iface} -j {CHAIN}"]
        if mine != [1]:
            ipt("-I", "FORWARD", "1", "-i", self.iface, "-j", CHAIN)
            for n in reversed(mine):
                ipt("-D", "FORWARD", str(n + 1))
        if ipt("-C", "FORWARD", *self.back(), check=False).returncode:
            ipt("-I", "FORWARD", "2", *self.back())
        if ipt("-t", "nat", "-C", "POSTROUTING", *self.nat(), check=False).returncode:
            ipt("-t", "nat", "-A", "POSTROUTING", *self.nat())
        # IPv6 is never passed on from the IoT WiFi
        v6 = ["FORWARD", "-i", self.iface, "-j", "DROP"]
        if run("ip6tables-nft", "-w", "5", "-C", *v6, check=False).returncode:
            run("ip6tables-nft", "-w", "5", "-I", *v6, check=False)

    def close(self):
        if self.wan:
            while not ipt("-t", "nat", "-D", "POSTROUTING", *self.nat(), check=False).returncode:
                pass
            while not ipt("-D", "FORWARD", *self.back(), check=False).returncode:
                pass
        while not ipt("-D", "FORWARD", "-i", self.iface, "-j", CHAIN, check=False).returncode:
            pass
        ipt("-F", CHAIN, check=False)
        ipt("-X", CHAIN, check=False)
        run("ip6tables-nft", "-w", "5", "-D", "FORWARD", "-i", self.iface, "-j", "DROP", check=False)
        self.applied = None

    def tick(self):
        with self.lock:
            for mac in [m for m, t in self.until.items() if t <= time.time()]:
                del self.until[mac]
                if mac in self.devices:
                    log(f"Time is up, internet blocked again: {self.label(mac)}")
            self.scan()
            self.apply()

    # ---------- page ----------
    def status(self):
        with self.lock:
            now = time.time()
            return {
                "internet_time": self.ntp, "access_point_open": self.ap_open,
                "devices": [{
                    "mac": mac, "name": d["name"], "ip": d["ip"], "allow": d["allow"],
                    "seconds_left": max(0, int(self.until.get(mac, 0) - now)),
                    "first_seen": d["first_seen"], "known": mac in self.present,
                } for mac, d in self.devices.items()],
            }

    def change(self, action, body):
        mac = str(body.get("mac", "")).lower()
        with self.lock:
            dev = self.devices.get(mac)
            if dev is None:
                raise ValueError("unknown device")
            if action == "allow":
                dev["allow"] = body.get("on") is True
                self.until.pop(mac, None)
                log(f"Internet {'allowed' if dev['allow'] else 'blocked'}: {self.label(mac)}")
            elif action == "temporary":
                minutes = min(240, max(1, int(body.get("minutes", 30))))
                dev["allow"] = False
                self.until[mac] = time.time() + minutes * 60
                log(f"Internet allowed for {minutes} min: {self.label(mac)}")
            elif action == "name":
                dev["name"] = str(body.get("name", "")).strip()[:40]
            elif action == "forget":
                if mac in self.present:
                    raise ValueError("device is still connected")
                del self.devices[mac]
                self.until.pop(mac, None)
            else:
                raise ValueError("unknown action")
            self.save()
        self.tick()


def handler(fw):
    class Handler(BaseHTTPRequestHandler):
        def answer(self, code, body, kind="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def trusted(self):
            if self.client_address[0] == PROXY:
                return True
            self.answer(403, {"error": "Open this page from the Home Assistant sidebar."})
            return False

        def do_GET(self):
            if not self.trusted():
                return
            path = self.path.split("?")[0].strip("/")
            if path == "":
                with open(os.path.join(HERE, "index.html"), "rb") as f:
                    self.answer(200, f.read(), "text/html; charset=utf-8")
            elif path == "api/devices":
                self.answer(200, fw.status())
            else:
                self.answer(404, {"error": "not found"})

        def do_POST(self):
            if not self.trusted():
                return
            # a JSON body can't be sent by a form on a foreign website
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                return self.answer(415, {"error": "JSON only"})
            try:
                size = int(self.headers.get("Content-Length", 0))
                if size > 4096:
                    raise ValueError("too large")
                body = json.loads(self.rfile.read(size))
                if not isinstance(body, dict):
                    raise ValueError("object expected")
                fw.change(self.path.strip("/").removeprefix("api/"), body)
                self.answer(200, fw.status())
            except (ValueError, TypeError) as err:
                self.answer(400, {"error": str(err)})
            except Exception as err:  # the rules could not be set
                log(f"Error: {err}")
                self.answer(500, {"error": "Firewall error, see the app's log"})

        def log_message(self, *args):
            pass
    return Handler


def main():
    fw = Firewall()
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    fw.close()
    fw.tick()
    log(f"Firewall active on {fw.iface}, internet time: {'on' if fw.ntp else 'off'}, allowed: "
        + (", ".join(fw.label(m) for m in fw.devices if fw.allowed(m)) or "nobody"))
    server = ThreadingHTTPServer((BIND, PORT), handler(fw))
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    while not stop.wait(CHECK):
        try:
            fw.tick()
        except Exception as err:
            log(f"Error, trying again: {err}")
    with fw.lock:
        fw.close()
    log("Stopped, everything is closed again")


if __name__ == "__main__":
    main()
