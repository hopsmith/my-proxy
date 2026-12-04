"""Разбор ссылок и тела подписки (myproxy.links): vless/trojan/ss/vmess → исходящие xray."""
import base64
import gzip
import json
import unittest

from support import UUID, b64, outbound, ss, vless, vmess

from myproxy import links

V = f"vless://{UUID}@"


class ParseVless(unittest.TestCase):
    def test_reality(self):
        ob = links.parse_link(vless(query="type=tcp&security=reality&sni=www.example.com&pbk=PBK&sid=0a"
                                          "&flow=xtls-rprx-vision&spx=%2F"))
        self.assertEqual(ob["protocol"], "vless")
        user = ob["settings"]["vnext"][0]
        self.assertEqual((user["address"], user["port"]), ("192.0.2.10", 443))
        self.assertEqual(user["users"], [{"id": UUID, "encryption": "none", "flow": "xtls-rprx-vision"}])
        st = ob["streamSettings"]
        self.assertEqual((st["network"], st["security"]), ("tcp", "reality"))
        self.assertEqual(st["realitySettings"], {"serverName": "www.example.com", "fingerprint": "chrome",
                                                 "publicKey": "PBK", "shortId": "0a", "spiderX": "/"})
        # только IPv4 до узлов и TCP keepalive
        self.assertEqual(st["sockopt"], {"tcpKeepAliveIdle": 10, "tcpKeepAliveInterval": 3, "domainStrategy": "UseIPv4"})

    def test_no_port_and_no_flow(self):
        ob = links.parse_link(f"{V}203.0.113.11?security=none#x")
        self.assertEqual(ob["settings"]["vnext"][0]["port"], 443)
        self.assertNotIn("flow", ob["settings"]["vnext"][0]["users"][0])
        self.assertEqual(ob["streamSettings"]["security"], "none")

    def test_raw_is_tcp_and_pqv(self):
        st = links.parse_link(f"{V}203.0.113.8:443?type=raw&security=reality&sni=b.example.com&pbk=Y&pqv=ZZZ"
                              "&fp=safari")["streamSettings"]
        self.assertEqual(st["network"], "tcp")
        self.assertEqual(st["realitySettings"]["mldsa65Verify"], "ZZZ")
        self.assertEqual(st["realitySettings"]["fingerprint"], "safari")

    def test_xhttp_tls(self):
        st = links.parse_link(f"{V}198.51.100.7:8443?type=xhttp&security=tls&sni=cdn.example.net&path=%2Fx"
                              "&mode=packet-up&host=cdn.example.net&alpn=h2,http/1.1"
                              "&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D")["streamSettings"]
        self.assertEqual(st["xhttpSettings"], {"path": "/x", "mode": "packet-up", "host": "cdn.example.net",
                                               "extra": {"xPaddingBytes": "100-1000"}})
        self.assertEqual(st["tlsSettings"], {"serverName": "cdn.example.net", "fingerprint": "chrome",
                                             "alpn": ["h2", "http/1.1"]})

    def test_xhttp_bad_extra_is_ignored(self):
        st = links.parse_link(f"{V}198.51.100.8:443?type=xhttp&extra=notjson")["streamSettings"]
        self.assertEqual(st["xhttpSettings"], {"path": "/", "mode": "auto"})

    def test_tls_server_name_fallbacks(self):
        st = links.parse_link(f"{V}ws.example.org:443?type=ws&security=tls&path=%2Fws&host=h.example.org")
        self.assertEqual(st["streamSettings"]["tlsSettings"]["serverName"], "h.example.org")
        self.assertEqual(st["streamSettings"]["wsSettings"], {"path": "/ws", "host": "h.example.org"})
        st = links.parse_link(f"{V}ws.example.org:443?type=ws&security=tls")["streamSettings"]
        self.assertEqual(st["tlsSettings"]["serverName"], "ws.example.org")

    def test_grpc_httpupgrade_tcp_http(self):
        g = links.parse_link(f"{V}203.0.113.5:443?type=grpc&serviceName=svc&mode=multi")["streamSettings"]
        self.assertEqual(g["grpcSettings"], {"serviceName": "svc", "multiMode": True})
        h = links.parse_link(f"{V}203.0.113.6:80?type=httpupgrade&path=%2Fhu&host=h.example.com")["streamSettings"]
        self.assertEqual(h["httpupgradeSettings"], {"path": "/hu", "host": "h.example.com"})
        t = links.parse_link(f"{V}203.0.113.7:80?type=tcp&headerType=http&host=h.example.com")["streamSettings"]
        self.assertEqual(t["tcpSettings"]["header"]["request"], {"headers": {"Host": ["h.example.com"]}, "path": ["/"]})


class ParseOther(unittest.TestCase):
    def test_trojan(self):
        ob = links.parse_link("trojan://p%40ss@203.0.113.10#T")
        self.assertEqual(ob["settings"]["servers"], [{"address": "203.0.113.10", "port": 443, "password": "p@ss"}])
        self.assertEqual(ob["streamSettings"]["security"], "tls")          # по умолчанию — tls
        ob = links.parse_link("trojan://x@203.0.113.9:8443?security=tls&sni=t.example.com&allowInsecure=1")
        self.assertTrue(ob["streamSettings"]["tlsSettings"]["allowInsecure"])

    def test_ss_sip002_base64_userinfo(self):
        ob = links.parse_link(ss())
        self.assertEqual(ob["protocol"], "shadowsocks")
        self.assertEqual(ob["settings"]["servers"], [{"address": "192.0.2.20", "port": 8388,
                                                      "method": "chacha20-ietf-poly1305", "password": "fakepassword"}])
        self.assertEqual(ob["streamSettings"]["sockopt"]["domainStrategy"], "UseIPv4")

    def test_ss_plain_userinfo_2022(self):
        srv = links.parse_link("ss://2022-blake3-aes-256-gcm:FAKEKEY%3D@192.0.2.21:20443#S")["settings"]["servers"][0]
        self.assertEqual((srv["method"], srv["password"], srv["port"]), ("2022-blake3-aes-256-gcm", "FAKEKEY=", 20443))

    def test_ss_legacy_whole_base64_ipv6_and_no_padding(self):
        srv = links.parse_link("ss://" + b64("aes-256-gcm:pw@192.0.2.22:8389") + "#L")["settings"]["servers"][0]
        self.assertEqual((srv["address"], srv["port"], srv["password"]), ("192.0.2.22", 8389, "pw"))
        srv = links.parse_link("ss://" + b64("aes-128-gcm:pw") + "@[2001:db8::1]:8388")["settings"]["servers"][0]
        self.assertEqual(srv["address"], "2001:db8::1")
        srv = links.parse_link("ss://" + b64("aes-128-gcm:pw").rstrip("=") + "@192.0.2.24:8388/#N")
        self.assertEqual(srv["settings"]["servers"][0]["method"], "aes-128-gcm")

    def test_ss_plugin_not_supported(self):
        with self.assertRaises(ValueError):
            links.parse_link("ss://" + b64("aes-128-gcm:pw") + "@192.0.2.23:8388/?plugin=obfs-local%3Bobfs%3Dhttp")

    def test_vmess(self):
        ob = links.parse_link(vmess(net="ws", host="vm.example.com", path="/vm", tls="tls", sni="vm.example.com"))
        self.assertEqual(ob["settings"]["vnext"][0]["users"], [{"id": UUID, "alterId": 0, "security": "auto"}])
        self.assertEqual(ob["settings"]["vnext"][0]["port"], 443)
        st = ob["streamSettings"]
        self.assertEqual((st["network"], st["security"]), ("ws", "tls"))
        self.assertEqual(st["wsSettings"], {"path": "/vm", "host": "vm.example.com"})

    def test_unsupported_and_case(self):
        with self.assertRaises(ValueError):
            links.parse_link("hysteria2://x@203.0.113.40:443#H")
        self.assertEqual(links.parse_link("  VLESS://" + UUID + "@203.0.113.41:443  ")["protocol"], "vless")

    def test_link_name(self):
        self.assertEqual(links.link_name(vless(name="%20Нидерланды%20%232%20")), "Нидерланды #2")
        self.assertEqual(links.link_name(vmess(ps="Имя")), "Имя")
        self.assertEqual(links.link_name("vmess://!!!"), "")
        self.assertEqual(links.link_name(f"{V}192.0.2.1:443"), "")


class DecodeSubscription(unittest.TestCase):
    LIST = "\n".join([vless(name="A"), "# комментарий", "", ss(name="B"), "hysteria2://x@y:1#C", "мусор",
                      vmess(ps="D"), "ss://garbage"])

    def names(self, body):
        return [n["name"] for n in links.decode_subscription(body)]

    def test_link_list_in_any_wrapping(self):
        raw = self.LIST.encode()
        for body in (raw, base64.b64encode(raw), base64.urlsafe_b64encode(raw).rstrip(b"="), gzip.compress(raw),
                     b"\xef\xbb\xbf" + raw):
            self.assertEqual(self.names(body), ["A", "B", "D"])

    def test_name_falls_back_to_address(self):
        nodes = links.decode_subscription(f"{V}192.0.2.5:443?security=none".encode())
        self.assertEqual(nodes[0]["name"], "192.0.2.5:443?security=none")

    def test_garbage(self):
        for body in (b"", b"plain text", b"!!!", b"[not json", b"{broken"):
            self.assertEqual(links.decode_subscription(body), [])

    def test_xray_json_configs(self):
        cfgs = [{"remarks": "Один", "outbounds": [dict(outbound("192.0.2.50"), tag="proxy", sendThrough="0.0.0.0",
                                                       streamSettings={"network": "tcp"}),
                                                  {"protocol": "freedom"}, {"protocol": "dns"}, "junk"]},
                {"remark": "Два", "outbounds": [outbound("192.0.2.51"), outbound("192.0.2.52")]},
                {"remarks": "Цепочка", "outbounds": [dict(outbound("192.0.2.53"),
                                                          streamSettings={"sockopt": {"dialerProxy": "x"}})]},
                "not a dict"]
        nodes = links.decode_subscription(json.dumps(cfgs).encode())
        self.assertEqual([n["name"] for n in nodes], ["Один", "Два #1", "Два #2"])
        first = nodes[0]["outbound"]
        self.assertNotIn("tag", first)
        self.assertNotIn("sendThrough", first)
        self.assertEqual(first["streamSettings"]["sockopt"], {"domainStrategy": "UseIPv4"})
        self.assertNotIn("streamSettings", nodes[1]["outbound"])          # без streamSettings — не добавляется
        single = links.decode_subscription(json.dumps(cfgs[0]).encode())
        self.assertEqual([n["name"] for n in single], ["Один"])


class NodeIdentity(unittest.TestCase):
    def test_node_id_is_stable(self):
        a = {"protocol": "vless", "settings": {"x": 1, "y": [1, 2]}}
        b = {"settings": {"y": [1, 2], "x": 1}, "protocol": "vless"}
        self.assertEqual(links.node_id(a), links.node_id(b))
        self.assertRegex(links.node_id(a), r"^[0-9a-f]{10}$")
        self.assertNotEqual(links.node_id(a), links.node_id(outbound("192.0.2.1")))

    def test_node_host(self):
        self.assertEqual(links.node_host(outbound("192.0.2.1", 8443)), "192.0.2.1:8443")
        self.assertEqual(links.node_host(links.parse_link(ss())), "192.0.2.20:8388")
        self.assertEqual(links.node_host({"settings": {"address": "192.0.2.2", "port": 1}}), "192.0.2.2:1")
        self.assertEqual(links.node_host({}), "?")

    def test_node_names(self):
        ob = links.parse_link(f"{V}203.0.113.5:443?type=ws&security=tls&sni=s.example.com&host=h.example.com")
        self.assertEqual(links.node_names(ob), {"203.0.113.5", "s.example.com", "h.example.com"})
        self.assertEqual(links.node_names({}), set())


class Shadowsocks2022(unittest.TestCase):
    """Shadowsocks-2022 в xray рвёт соединение после 300 с без данных — такие выходы надо узнавать."""

    def test_recognised_by_method(self):
        self.assertTrue(links.ss2022(links.parse_link(ss(method="2022-blake3-aes-256-gcm", password="QUJD"))))
        self.assertTrue(links.ss2022(links.parse_link(ss(method="2022-blake3-chacha20-poly1305", password="QUJD"))))
        for other in (ss(), ss(method="aes-256-gcm"), vmess()):
            self.assertFalse(links.ss2022(links.parse_link(other)), other)
        for odd in (None, {}, {"protocol": "shadowsocks"}, {"protocol": "shadowsocks", "settings": {"servers": []}}):
            self.assertFalse(links.ss2022(odd), odd)


if __name__ == "__main__":
    unittest.main()
