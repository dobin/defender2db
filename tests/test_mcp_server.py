import unittest
from unittest.mock import patch

from defender2yara.mcp_server import _allowed_hosts


class MCPServerConfigurationTests(unittest.TestCase):
    def test_domain_url_configures_exact_and_port_wildcard_hosts(self):
        with patch.dict('os.environ', {'DOMAIN': 'https://defendersearch.r00ted.ch'}):
            self.assertEqual(
                _allowed_hosts(),
                ['defendersearch.r00ted.ch', 'defendersearch.r00ted.ch:*'],
            )

    def test_domain_without_scheme_and_with_path_uses_hostname_only(self):
        with patch.dict('os.environ', {'DOMAIN': 'defendersearch.r00ted.ch/base/path'}):
            self.assertEqual(
                _allowed_hosts(),
                ['defendersearch.r00ted.ch', 'defendersearch.r00ted.ch:*'],
            )

    def test_missing_domain_allows_localhost(self):
        with patch.dict('os.environ', {}, clear=True):
            self.assertEqual(_allowed_hosts(), ['localhost', 'localhost:*'])
