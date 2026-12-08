"""TP XXE / injection XML. Entrées malveillantes uniquement sur fichier temporaire local.

La variante vulnérable est volontairement explicite : lxml n'active pas
nécessairement les entités externes par défaut. Ne pas copier en production.
"""
from pathlib import Path
from lxml import etree
from defusedxml import ElementTree as SecureET
from xml.etree import ElementTree as ET
import tempfile


def vulnerable_parse(xml: str) -> str:
    # DANGEREUX : active explicitement les entités externes pour ce TP local.
    parser = etree.XMLParser(load_dtd=True, resolve_entities=True, no_network=True)
    root = etree.fromstring(xml.encode('utf-8'), parser=parser)
    return ''.join(root.itertext())


def safe_parse(xml: str) -> str:
    # defusedxml interdit par défaut les entités externes.
    # forbid_dtd=True refuse aussi toute déclaration DOCTYPE/DTD.
    root = SecureET.fromstring(xml, forbid_dtd=True)
    return ''.join(root.itertext())


def vulnerable_build(name: str) -> str:
    # DANGEREUX : l'entrée de l'utilisateur peut devenir une balise XML.
    return '<user><name>' + name + '</name></user>'


def safe_build(name: str) -> str:
    # L'entrée de l'utilisateur est traitée comme du texte, pas comme du XML.
    root = ET.Element('user')
    ET.SubElement(root, 'name').text = name
    return ET.tostring(root, encoding='unicode')


def main() -> None:
    with tempfile.TemporaryDirectory(prefix='xxe-tp-') as directory:
        secret = Path(directory) / 'fichier-test.txt'
        secret.write_text('DEMO_LOCAL_SEULEMENT', encoding='utf-8')
        xxe = (f'<!DOCTYPE a [<!ENTITY demo SYSTEM "{secret.as_uri()}">]>'
               '<a>&demo;</a>')
        print('[XXE vulnérable]', vulnerable_parse(xxe))
        try:
            safe_parse(xxe)
        except Exception:
            print('[XXE corrigé] REFUSÉ (DTD interdite)')

    name = 'Alice</name><admin>true</admin><name>Bob'
    injected = vulnerable_build(name)
    protected = safe_build(name)
    print('[Injection vulnérable] balises admin =',
          len(etree.fromstring(injected.encode()).findall('.//admin')))
    print('[Injection corrigée] balises admin =',
          len(SecureET.fromstring(protected).findall('.//admin')))


if __name__ == '__main__':
    main()
