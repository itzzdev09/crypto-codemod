import javax.crypto.Cipher;
import java.security.KeyPairGenerator;

public class Sample {
    void go() throws Exception {
        KeyPairGenerator.getInstance("RSA");   // quantum-vulnerable
        Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        KeyPairGenerator.getInstance("EC");    // ECDSA signature
        String proto = "TLSv1.1";              // legacy TLS (auto-fix)
    }
}
