import java.nio.file.Files;
import java.nio.file.Path;
import javax.xml.parsers.DocumentBuilderFactory;
import org.xml.sax.InputSource;
import java.io.StringReader;

public class XmlSecurityTests {
    static int ok = 0;
    static void check(boolean v, String name) {
        if (!v) throw new AssertionError(name);
        ok++;
        System.out.println("OK " + ok + " - " + name);
    }
    static int countAdmins(String xml) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return f.newDocumentBuilder().parse(new InputSource(new StringReader(xml)))
                .getElementsByTagName("admin").getLength();
    }
    public static void main(String[] args) throws Exception {
        Path temp = Files.createTempFile("xxe-test-", ".txt");
        try {
            Files.writeString(temp, "TEST_LOCAL");
            String xxe = "<!DOCTYPE a [<!ENTITY e SYSTEM '" + temp.toUri() + "'>]><a>&e;</a>";
            check(XmlSecurityDemo.vulnerableParse(xxe).contains("TEST_LOCAL"), "XXE : lecture du fichier de test");
            boolean refused = false;
            try { XmlSecurityDemo.safeParse(xxe); } catch (Exception ex) { refused = true; }
            check(refused, "XXE : DOCTYPE refusé");
            check("bonjour".equals(XmlSecurityDemo.safeParse("<a>bonjour</a>")), "XML normal accepté");
            String injection = "A</name><admin>true</admin><name>B";
            check(countAdmins(XmlSecurityDemo.vulnerableBuild(injection)) == 1, "Concaténation : balise injectée");
            check(countAdmins(XmlSecurityDemo.safeBuild(injection)) == 0, "DOM : aucune balise injectée");
            check(XmlSecurityDemo.safeBuild(injection).contains("&lt;"), "DOM : caractères XML échappés");
            System.out.println("TOTAL : " + ok + " tests réussis");
        } finally {
            Files.deleteIfExists(temp);
        }
    }
}
