import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import javax.crypto.Cipher;

/** Demo file for the scanner: token signing and key wrapping. */
public class TokenService {
    private static final int RSA_BITS = 2048;

    KeyPair newKeys() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(RSA_BITS);
        return g.generateKeyPair();
    }

    Signature signer() throws Exception {
        return Signature.getInstance("SHA256withECDSA");
    }

    Cipher wrapper() throws Exception {
        return Cipher.getInstance("RSA/ECB/PKCS1Padding");
    }
}
