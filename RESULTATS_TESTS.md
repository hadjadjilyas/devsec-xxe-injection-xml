# Résultats des tests — 8 décembre 2026

Environnement d'exécution : OpenJDK 21, Python 3.13, lxml 6.1.1, defusedxml 0.7.1.

## Java

Commande : `cd java && javac XmlSecurityDemo.java XmlSecurityTests.java && java XmlSecurityTests`

Résultat : `TOTAL : 6 tests réussis`.

## Python

Commande : `cd python && python -m unittest -v test_xml_security.py`

Résultat : `Ran 6 tests ... OK`.

## Démonstration

- XXE vulnérable : un **fichier temporaire créé par le test** est lu.
- XXE corrigée : `DOCTYPE` rejeté.
- Injection XML vulnérable : une balise `<admin>` apparaît.
- Construction sécurisée : aucune balise `<admin>` injectée.

Cette preuve porte sur ces cas testés dans cet environnement ; elle ne garantit pas la sécurité de tous les traitements XML.
