"""Конфиги xray (myproxy.xray_config): выходы, цепочки узел → выход, маршрут, рабочий конфиг службы."""
import copy
import unittest

from support import UUID, outbound, ss

from myproxy import const, links, xray_config

SUB = {"name": "alpha", "url": "https://sub.example.com/a"}
DE = {"name": "de", "label": "Германия", "link": ss(host="192.0.2.20")}
FI = {"name": "fi", "address": "198.51.100.5", "port": "20443", "method": "2022-blake3-aes-256-gcm",
      "password": "FAKE"}
SRV = {"name": "my", "address": "203.0.113.9", "port": "443", "uuid": UUID, "sni": "www.example.com", "pbk": "PBK"}
CFG = dict(const.DEFAULTS, subscriptions=[SUB], exits=[DE, FI], exit="de", exit_fallback=["fi"],
           http_port=12809, socks_port=12808, api_port=12812)


def node(i):
    ob = outbound(f"192.0.2.{i}")
    return {"id": links.node_id(ob), "name": f"Узел {i}", "sub": "alpha", "outbound": ob, "host": f"192.0.2.{i}:443"}


class Outbounds(unittest.TestCase):
    def test_exit_outbound_variants(self):
        self.assertEqual(xray_config.exit_outbound(DE)["protocol"], "shadowsocks")
        self.assertEqual(xray_config.exit_outbound(FI)["settings"]["servers"],
                         [{"address": "198.51.100.5", "port": 20443, "method": "2022-blake3-aes-256-gcm",
                           "password": "FAKE"}])
        raw = {"name": "ob", "outbound": dict(outbound("192.0.2.71"), tag="old")}
        ob = xray_config.exit_outbound(raw)
        self.assertNotIn("tag", ob)
        self.assertEqual(raw["outbound"]["tag"], "old")                     # исходник не меняется
        with self.assertRaises(ValueError):
            xray_config.exit_outbound({"name": "empty"})

    def test_server_outbound_defaults(self):
        ob = xray_config.server_outbound(SRV)
        user = ob["settings"]["vnext"][0]
        self.assertEqual((user["port"], user["users"][0]["flow"]), (443, "xtls-rprx-vision"))
        self.assertEqual(ob["streamSettings"]["realitySettings"],
                         {"serverName": "www.example.com", "fingerprint": "safari", "publicKey": "PBK", "shortId": ""})


class Shadowsocks2022Exits(unittest.TestCase):
    def test_which_exits_cut_silence(self):
        self.assertEqual(xray_config.ss2022_exits(CFG), ["fi"])                  # fi — 2022-blake3-aes-256-gcm
        self.assertEqual(xray_config.ss2022_exits(dict(CFG, exits=[DE, {"name": "broken"}, FI])), ["fi"])
        self.assertEqual(xray_config.ss2022_exits(dict(CFG, exits=[DE])), [])


class Chains(unittest.TestCase):
    def test_node_and_direct_are_single_hop(self):
        n = node(1)
        for ex in ("node", "direct"):
            hop, ch = xray_config.chain_parts(CFG, n, ex, "p-x-1")
            self.assertIsNone(hop)
            self.assertEqual(ch, dict(n["outbound"], tag="p-x-1"))
        self.assertNotIn("tag", n["outbound"])

    def test_exit_goes_through_node(self):
        n = node(2)
        hop, ch = xray_config.chain_parts(CFG, n, "de", "p-de-" + n["id"])
        self.assertEqual(hop, dict(n["outbound"], tag="h-" + n["id"]))
        self.assertEqual(ch["tag"], "p-de-" + n["id"])
        self.assertEqual(ch["streamSettings"]["sockopt"]["dialerProxy"], "h-" + n["id"])
        self.assertEqual(ch["settings"]["servers"][0]["address"], "192.0.2.20")

    def test_direct_nodes_only_without_subscriptions(self):
        self.assertEqual(xray_config.direct_nodes(CFG), [])
        nodes = xray_config.direct_nodes(dict(CFG, subscriptions=[], server=SRV, exits=[DE, {"name": "bad"}]))
        self.assertEqual([(n["name"], n["sub"], n["host"]) for n in nodes],
                         [("my", "direct", "203.0.113.9:443"), ("Германия", "direct", "192.0.2.20:8388")])
        self.assertEqual(nodes[1]["id"], links.node_id(nodes[1]["outbound"]))


class Routing(unittest.TestCase):
    def test_balancers_and_rule(self):
        r = xray_config.routing(CFG, ["fi", "de"], "de", True)
        self.assertEqual([b["tag"] for b in r["balancers"]], ["bal-fi", "bal-de"])
        self.assertEqual(r["balancers"][1]["selector"], ["p-de-"])
        self.assertEqual(r["balancers"][1]["fallbackTag"], "fb")
        self.assertEqual(r["rules"], [{"ruleTag": "main", "type": "field", "inboundTag": ["http-in", "socks-in"],
                                       "balancerTag": "bal-de"}])

    def test_no_pool_goes_to_fallback_or_block(self):
        self.assertEqual(xray_config.routing(CFG, [], "de", True)["rules"][0]["outboundTag"], "fb")
        r = xray_config.routing(dict(CFG, socks_port=0), ["fi"], "de", False)
        self.assertEqual(r["rules"][0]["outboundTag"], "block")
        self.assertEqual(r["rules"][0]["inboundTag"], ["http-in"])
        self.assertNotIn("fallbackTag", r["balancers"][0])

    def test_build_prod(self):
        a, b = node(1), node(2)
        before = copy.deepcopy([a, b])
        conf = xray_config.build_prod(CFG, [a, b], {"de": [a["id"], b["id"], "missing000"], "fi": [b["id"]]},
                                      ["fi", a["id"]], "de")
        self.assertEqual([a, b], before)
        tags = [o["tag"] for o in conf["outbounds"]]
        self.assertEqual(tags[0], "block")                          # по умолчанию — никуда мимо туннеля
        self.assertEqual(sorted(t for t in tags if t.startswith("h-")), sorted(["h-" + a["id"], "h-" + b["id"]]))
        self.assertIn("p-de-" + a["id"], tags)
        self.assertIn("p-fi-" + b["id"], tags)
        self.assertIn("fb", tags)
        self.assertEqual(len(tags), len(set(tags)))
        self.assertEqual(conf["inbounds"], [
            {"tag": "http-in", "listen": "127.0.0.1", "port": 12809, "protocol": "http"},
            {"tag": "socks-in", "listen": "127.0.0.1", "port": 12808, "protocol": "socks",
             "settings": {"auth": "noauth", "udp": False}}])
        self.assertEqual(conf["api"]["listen"], "127.0.0.1:12812")
        self.assertEqual(conf["log"]["error"], str(const.XRAY_LOG))
        self.assertEqual(conf["burstObservatory"]["subjectSelector"], ["p-"])
        self.assertEqual(conf["routing"]["rules"][0]["balancerTag"], "bal-de")

    def test_build_prod_without_fallback(self):
        a = node(3)
        conf = xray_config.build_prod(dict(CFG, socks_port=0), [a], {"node": [a["id"]]}, ["fi", "nope"], "node")
        self.assertEqual([o["tag"] for o in conf["outbounds"]], ["block", "p-node-" + a["id"]])
        self.assertEqual(len(conf["inbounds"]), 1)
        self.assertNotIn("fallbackTag", conf["routing"]["balancers"][0])


if __name__ == "__main__":
    unittest.main()
