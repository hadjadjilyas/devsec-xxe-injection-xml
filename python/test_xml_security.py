"""Six tests simples avant/après, sur un fichier temporaire fictif."""
import tempfile
import unittest
from pathlib import Path
from lxml import etree
from defusedxml import ElementTree as SecureET
from xml_security_demo import (vulnerable_parse, safe_parse,
                               vulnerable_build, safe_build)


class XmlSecurityTests(unittest.TestCase):
    def test_01_xxe_vulnerable_lit_fichier_local_de_test(self):
        with tempfile.TemporaryDirectory(prefix='xxe-test-') as directory:
            file = Path(directory) / 'test.txt'
            file.write_text('TEST_LOCAL', encoding='utf-8')
            xxe = (f'<!DOCTYPE a [<!ENTITY x SYSTEM "{file.as_uri()}">]>'
                   '<a>&x;</a>')
            self.assertEqual('TEST_LOCAL', vulnerable_parse(xxe))

    def test_02_xxe_securise_refuse_dtd(self):
        with self.assertRaises(Exception):
            safe_parse('<!DOCTYPE a [<!ENTITY x "abc">]><a>&x;</a>')

    def test_03_xml_normal_accepte(self):
        self.assertEqual('bonjour', safe_parse('<a>bonjour</a>'))

    def test_04_concatenation_injecte_admin(self):
        user = 'Alice</name><admin>true</admin><name>Bob'
        root = etree.fromstring(vulnerable_build(user).encode())
        self.assertEqual(1, len(root.findall('.//admin')))

    def test_05_construction_sure_pas_admin(self):
        user = 'Alice</name><admin>true</admin><name>Bob'
        root = SecureET.fromstring(safe_build(user))
        self.assertEqual(0, len(root.findall('.//admin')))

    def test_06_construction_sure_echappe_caracteres(self):
        self.assertIn('&lt;', safe_build('<tag>'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
