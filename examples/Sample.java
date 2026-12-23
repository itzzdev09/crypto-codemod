import java.security.KeyPairGenerator;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.net.ssl.SSLContext;

public class Sample {
    void go() throws Exception {
        KeyPairGenerator.getInstance("EC");
        Signature.getInstance("SHA256withECDSA");
        Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        SSLContext.getInstance("TLSv1.1");     // legacy TLS (auto-fix)
    }
}
