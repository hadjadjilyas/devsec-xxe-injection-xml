import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.xml.sax.InputSource;

public class XmlSecurityDemo {
    private static Document parse(String xml, boolean safe) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        if (safe) {
            // Refuser complètement les DTD : cela bloque notre démonstration XXE.
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        } else {
            // Configuration volontairement dangereuse pour le TP local, pas pour la production.
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", true);
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "file");
        }
        return factory.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
    }

    public static String vulnerableParse(String xml) throws Exception {
        return parse(xml, false).getDocumentElement().getTextContent();
    }

    public static String safeParse(String xml) throws Exception {
        return parse(xml, true).getDocumentElement().getTextContent();
    }

    public static String vulnerableBuild(String user) {
        return "<user><name>" + user + "</name></user>";
    }

    public static String safeBuild(String user) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        Document document = f.newDocumentBuilder().newDocument();
        Element root = document.createElement("user");
        document.appendChild(root);
        Element name = document.createElement("name");
        name.setTextContent(user); // traitement comme texte, pas comme balisage XML
        root.appendChild(name);
        javax.xml.transform.TransformerFactory tf = javax.xml.transform.TransformerFactory.newInstance();
        tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
        java.io.StringWriter writer = new java.io.StringWriter();
        tf.newTransformer().transform(new javax.xml.transform.dom.DOMSource(document),
              new javax.xml.transform.stream.StreamResult(writer));
        return writer.toString();
    }

    public static void main(String[] args) throws Exception {
        // Fichier temporaire créé par le TP : ne lit AUCUN fichier sensible réel.
        Path temp = Files.createTempFile("xxe-demo-", ".txt");
        try {
            Files.writeString(temp, "DEMO_LOCAL_SEULEMENT", StandardCharsets.UTF_8);
            String payload = "<!DOCTYPE x [<!ENTITY demo SYSTEM '" + temp.toUri() + "'>]>" +
                    "<message>&demo;</message>";
            System.out.println("[XXE vulnérable] " + vulnerableParse(payload));
            try {
                System.out.println("[XXE corrigé] " + safeParse(payload));
            } catch (Exception e) {
                System.out.println("[XXE corrigé] REFUSÉ (DOCTYPE interdit)");
            }
            String name = "Alice</name><admin>true</admin><name>Bob";
            String bad = vulnerableBuild(name);
            String good = safeBuild(name);
            System.out.println("[Injection XML vulnérable] élément admin présent = " +
                (parse(bad, true).getElementsByTagName("admin").getLength() > 0));
            System.out.println("[Injection XML corrigée] élément admin présent = " +
                (parse(good, true).getElementsByTagName("admin").getLength() > 0));
        } finally {
            Files.deleteIfExists(temp);
        }
    }
}
