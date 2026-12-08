# DevSec EFREI — XXE et injection XML

**Java + Python · code vulnérable (TP isolé) / corrigé · 6 tests par langage**

Projet de démonstration associé au thème **XXE et injection XML** (CERT IDS16-J, IDS17-J ; CWE-611, CWE-91, CWE-776).

## But

Trois situations différentes :

1. **XXE** : un parseur qui accepte les entités externes peut lire un fichier local accessible au processus.
2. **Injection XML** : concaténer une entrée utilisateur peut créer une nouvelle balise `<admin>` au lieu de conserver du texte.
3. **XML bomb** : les entités imbriquées peuvent provoquer une consommation excessive de ressources ; ce projet ne lance volontairement aucune bombe XML.

**Important :** Les comportements vulnérables sont **explicitement activés pour l'apprentissage**. Les réglages par défaut diffèrent selon les versions et les bibliothèques. Les démonstrations n'utilisent **aucun fichier sensible** : elles créent et détruisent un fichier temporaire contenant `TEST_LOCAL` ou `DEMO_LOCAL_SEULEMENT`. Ne pas exécuter les versions vulnérables sur des XML venant du réseau ou en production.

## Java (JDK 17+ ; testé avec OpenJDK 21)

Depuis la racine du dépôt :

```powershell
cd java
javac XmlSecurityDemo.java XmlSecurityTests.java
java XmlSecurityTests
java XmlSecurityDemo
```

**Résultat des tests :** `TOTAL : 6 tests réussis`.

- `vulnerableParse` autorise intentionnellement les entités externes (lecture de **notre seul fichier temporaire**).
- `safeParse` refuse les DTD et restreint les accès externes via JAXP.
- `vulnerableBuild` concatène un nom contrôlé par l'utilisateur dans une chaîne XML.
- `safeBuild` utilise `Document.createElement` + `setTextContent` : une valeur n'est plus interprétée comme une balise.

## Python (Python 3.10+ ; testé avec Python 3.13)

Depuis la racine du dépôt :

**Windows PowerShell** :

```powershell
cd python
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest -v test_xml_security.py
.\.venv\Scripts\python.exe xml_security_demo.py
```

**Linux / macOS** :

```bash
cd python
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m unittest -v test_xml_security.py
.venv/bin/python xml_security_demo.py
```

**Résultat :** `Ran 6 tests ... OK`.

- `lxml.etree.XMLParser(load_dtd=True, resolve_entities=True, no_network=True)` est volontairement **dangereux** : `no_network=True` n'interdit pas la lecture d'un fichier local.
- `defusedxml.ElementTree.fromstring(..., forbid_dtd=True)` refuse les DTD et les entités et sert à montrer le rejet de notre charge XXE.
- `ElementTree` construit un XML à partir d'éléments et traite la saisie comme du texte (sans injection de balise).

## Résultats avant / après

| Scénario | Vulnérable | Corrigé |
|---|---|---|
| Entité externe vers un fichier local fictif | Lit `TEST_LOCAL` | Rejette le document contenant la DTD |
| XML normal sans DTD | Accepté | Accepté |
| Nom avec `</name><admin>...` | Crée une balise `<admin>` | Conserve le texte, aucune balise `<admin>` |

## Ce que les corrections ne couvrent pas automatiquement

- Désactiver les DTD dans `DocumentBuilderFactory` n'impose pas de protections sur **tous** les autres parseurs (`SAXParser`, `XMLInputFactory`), transformations **XSLT** ou validations de schéma **XSD** ; chacun doit être configuré.
- Rejeter les entités ne suffit pas à prévenir une **injection XML par concaténation** : il faut construire les éléments ou échapper correctement les valeurs.
- Les limites de taille, profondeur, mémoire, durée et validation du schéma doivent être prises en compte contre l'épuisement de ressources.
- Les tests montrent un comportement sur notre configuration, pas la sécurité de toute une application.

## Références primaires

- [OWASP — XML External Entity Prevention](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)
- [Oracle — JAXP Security Guide](https://docs.oracle.com/en/java/javase/21/security/java-api-xml-processing-jaxp-security-guide.html)
- [MITRE CWE-611 — XXE](https://cwe.mitre.org/data/definitions/611.html)
- [MITRE CWE-91 — XML Injection](https://cwe.mitre.org/data/definitions/91.html)
- [MITRE CWE-776 — Improper Restriction of Recursive Entity References in DTDs](https://cwe.mitre.org/data/definitions/776.html)
- [Python — defusedxml documentation](https://pypi.org/project/defusedxml/)
- [CERT IDS16-J](https://wiki.sei.cmu.edu/confluence/display/java/IDS16-J.+Prevent+XML+Injection)
- [CERT IDS17-J](https://wiki.sei.cmu.edu/confluence/display/java/IDS17-J.+Prevent+XML+External+Entity+Attacks)

Ce dépôt contient des exemples volontairement vulnérables : **usage local et pédagogique uniquement**.
