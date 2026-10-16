import java.security.KeyPairGenerator;
import java.security.KeyPair;

public class RsaKeyGen {
    // Vulnerable: 1024-bit RSA
    public KeyPair weak() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(1024);
        return g.generateKeyPair();
    }
    // Better size, still quantum-vulnerable
    public KeyPair strong() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(3072);
        return g.generateKeyPair();
    }
}
