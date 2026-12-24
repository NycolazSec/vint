"""Regression cases for local answers. No weights, external services or real probes."""
import unittest

from vint.solve import solve


class DiagnosticTests(unittest.TestCase):
    def check_config(self, question, expected):
        result = solve(question)
        self.assertIsNotNone(result)
        self.assertEqual(result.reader, "configuration")
        self.assertEqual(result.value, expected)
        return result.text

    def test_gateway_outside(self):
        self.check_config("IP 192.168.1.50/24, passerelle 192.168.2.1, DNS 8.8.8.8. Pas d'Internet, pourquoi ?", "gateway_outside")

    def test_two_dns_with_comma(self):
        answer = self.check_config("IP 192.168.1.50/24, passerelle 192.168.2.1, DNS 8.8.8.8, 1.1.1.1. Pas d'Internet, pourquoi ?", "gateway_outside")
        self.assertIn("DNS 1.1.1.1", answer)

    def test_two_dns_french(self):
        answer = self.check_config("IP 10.1.5.20/24, passerelle 10.1.5.1, DNS 8.8.8.8 et 1.1.1.1. Pas d'Internet, pourquoi ?", "consistent")
        self.assertIn("DNS 1.1.1.1", answer)

    def test_two_dns_english(self):
        answer = self.check_config("IP 10.1.5.20/24, gateway 10.1.5.1, DNS 8.8.8.8 and 1.1.1.1. No internet, why?", "consistent")
        self.assertIn("DNS 1.1.1.1", answer)

    def test_no_self_ping(self):
        answer = self.check_config("IP 192.168.1.1/24, passerelle 192.168.2.1. Pas d'Internet, pourquoi ?", "gateway_outside")
        self.assertNotIn("ping 192.168.1.1", answer)

    def test_no_made_up_gateway(self):
        answer = self.check_config("IP 10.7.1.20/24, passerelle 10.7.2.1. Pas d'Internet, pourquoi ?", "gateway_outside")
        self.assertNotIn("ping 10.7.1.1", answer)

    def test_invalid_dns_not_recommended(self):
        answer = self.check_config("IP 10.0.0.8/24, passerelle 10.0.0.1, DNS 0.0.0.0. Pas d'Internet, pourquoi ?", "dns_invalid")
        self.assertNotIn("nslookup example.com 0.0.0.0", answer)
        self.assertIn("ping 10.0.0.1", answer)

    def test_valid_secondary_dns_remains_available(self):
        answer = self.check_config("IP 10.0.0.8/24, passerelle 10.0.0.1, DNS 0.0.0.0 et 10.0.0.9. Pas d'Internet, pourquoi ?", "dns_invalid")
        self.assertIn("nslookup example.com 10.0.0.9", answer)
        self.assertNotIn("nslookup example.com 0.0.0.0", answer)

    def test_do_not_discard_real_gateway(self):
        answer = self.check_config("IP 10.0.0.8/24, passerelle 10.0.0.254, DNS 10.0.0.9. Pas d'Internet, pourquoi ?", "consistent")
        self.assertIn("ping 10.0.0.254", answer)

    def test_labelled_machine_is_not_a_second_dns(self):
        from vint.solve.base import Q
        from vint.solve.netcalc import roles
        self.assertEqual(roles(Q("DNS 10.0.0.9 et IP 10.0.0.8/24"))[-1][0], "host")

    def test_host_route_needs_routing_context(self):
        result = solve("IP 10.0.0.1/32, passerelle 10.0.0.254. Pas d'Internet, pourquoi ?")
        self.assertIsNotNone(result)
        self.assertTrue(result.missing)
        self.assertNotIn("ping 10.0.0.1", result.text)
        self.assertNotIn("entre 10.0.0.1 et 10.0.0.1", result.text)

    def test_two_dns_with_other_separators(self):
        for sep in (" / ", " ; ", " ou ", " or ", ", ou "):
            answer = self.check_config(f"IP 10.1.5.20/24, passerelle 10.1.5.1, DNS 8.8.8.8{sep}1.1.1.1. Pas d'Internet, pourquoi ?", "consistent")
            self.assertIn("DNS 1.1.1.1", answer)
