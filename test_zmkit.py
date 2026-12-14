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
