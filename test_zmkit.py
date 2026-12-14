import base64
import configparser
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import yaml
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

import zmkit


class Kit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "vpn"
        zmkit.generate(self.root, "vpn.example.org", 51972, ["router", "mobile"])

    def read(self, path):
        return (self.root / path).read_text()

    def awg(self, label="awg"):
        root = self.root.parent / label
        zmkit.generate(root, "vpn.example.org", 51973, ["router", "mobile"],
                       protocol="amneziawg-3.1")
        return root

    def test_awg31(self):
        root = self.awg()
        server = (root / "keys/server.conf").read_text()
        header = re.search("HeaderProtectionKey = (.+)", server)[1]
        self.assertEqual(len(base64.b64decode(header, validate=True)), 32)
        self.assertNotIn(header, (self.awg("second") / "keys/server.conf").read_text())
        self.assertNotIn("DisableCookies", server)
        self.assertEqual(len(list((root / "clients").iterdir())), 2)
        for peer in ("router", "mobile"):
            data = (root / "clients" / (peer + ".conf")).read_text()
            for item in ["RandomTrailers = 1", "HeaderProtectionKey = " + header,
                         *(f"S{i} = 12" for i in range(1, 5))]:
                self.assertIn(item, data)
                self.assertIn(item, server)
            self.assertIn("Endpoint = vpn.example.org:51973", data)
            self.assertIn("Address = 10.207.64.", data)

    def test_awg_container(self):
        root = self.awg()
        service = yaml.safe_load((root / "compose.yaml").read_text())["services"]["vpn"]
        self.assertEqual(service["devices"], ["/dev/net/tun:/dev/net/tun"])
        self.assertEqual(service["healthcheck"]["test"][1], "awg")
        script = root / "build/start.sh"
        subprocess.run(["sh", "-n", script], check=True)
        self.assertIn("awg setconf zm0", script.read_text())
        self.assertNotIn("10.207.63.", script.read_text())
        self.assertIn("10.207.64.0/24", script.read_text())

    def test_no_legacy_awg(self):
        for version in ("amneziawg-2.0", "amneziawg", "amneziawg-3.0"):
            root = self.root.parent / version
            with self.assertRaises(ValueError):
                zmkit.generate(root, "vpn.example.org", 51973, ["router"], version)
            self.assertFalse(root.exists())

    def test_isolation(self):
        for file in self.root.rglob("*"):
            self.assertEqual(file.stat().st_mode & 0o077, 0)
        self.assertEqual(set(p.name for p in (self.root / "build").iterdir()),
                         {"Dockerfile", "start.sh"})
        with self.assertRaises(FileExistsError):
            zmkit.generate(self.root, "vpn.example.org", 51972, ["other"])

    def test_keys(self):
        server = self.read("keys/server.conf")
        key = re.search("PrivateKey = (.+)", server)[1]
        sk = X25519PrivateKey.from_private_bytes(base64.b64decode(key))
        shared = set()
        for i, peer in enumerate(("router", "mobile"), 2):
            config = configparser.ConfigParser()
            config.read_string(self.read(f"clients/{peer}.conf"))
            secret = config["Interface"]["PrivateKey"]
            self.assertNotIn(secret, server)
            self.assertNotIn(key, self.read(f"clients/{peer}.yaml"))
            ck = X25519PrivateKey.from_private_bytes(base64.b64decode(secret))
            sp = X25519PublicKey.from_public_bytes(base64.b64decode(config["Peer"]["PublicKey"]))
            pk = re.search(f"# {peer}\nPublicKey = (.+)\nAllowedIPs = (.+)", server)
            self.assertEqual(pk[2], f"10.207.63.{i}/32")
            self.assertEqual(pk[2], config["Interface"]["Address"])
            cp = X25519PublicKey.from_public_bytes(base64.b64decode(pk[1]))
            self.assertEqual(ck.exchange(sp), sk.exchange(cp))
            shared.add(ck.exchange(sp))
        self.assertEqual(len(shared), 2)

    def test_compose(self):
        svc = yaml.safe_load(self.read("compose.yaml"))["services"]["vpn"]
        self.assertEqual(svc["ports"], ["0.0.0.0:51972:51972/udp"])
        self.assertEqual(svc["volumes"], ["./keys:/keys:ro"])
        subprocess.run(["sh", "-n", self.root / "build/start.sh"], check=True)

    def test_policy(self):
        data = json.loads(self.read("clients/mobile.yaml"))
        rules = data["rules"]
        self.assertEqual(rules[-2:], ["GEOIP,RU,DIRECT", "MATCH,ZM"])
        self.assertEqual(data["proxies"][0]["name"], "ZM")
        for host, result in [("news.example.ru", "DIRECT"), ("vk.com", "DIRECT"),
                             ("a.xn--p1ai", "DIRECT"), ("notru.org", "ZM"),
                             ("vk.com.example.org", "ZM")]:
            match = any(host == d or host.endswith("." + d)
                        for _, d, _ in (r.split(",") for r in rules[:-2]))
            self.assertEqual("DIRECT" if match else "ZM", result)

    def test_input(self):
        for name in ("../path", "a\nPostUp", "x/y", ""):
            with self.assertRaises(ValueError):
                zmkit.validate("vpn.example.org", 51972, [name])
        with self.assertRaises(ValueError):
            zmkit.validate("vpn.example.org", 51972, ["x", "x"])
        with self.assertRaises(ValueError):
            zmkit.validate("a\n.test", 51972, ["x"])

    @patch("socket.getaddrinfo")
    def test_dns(self, lookup):
        lookup.return_value = [(None, None, None, None, ("1.1.1.1", 0))]
        zmkit.verify_dns("vpn.example.org", "1.1.1.1")
        with self.assertRaises(ValueError):
            zmkit.verify_dns("vpn.example.org", "8.8.8.8")
        lookup.return_value.append((None, None, None, None, ("::1", 0)))
        with self.assertRaises(ValueError):
            zmkit.verify_dns("vpn.example.org", "1.1.1.1")


if __name__ == "__main__":
    unittest.main()
