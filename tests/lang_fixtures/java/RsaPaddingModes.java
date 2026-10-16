import javax.crypto.Cipher;

public class RsaPaddingModes {
    // Vulnerable: PKCS#1 v1.5 encryption
    Cipher legacy() throws Exception {
        return Cipher.getInstance("RSA/ECB/PKCS1Padding");
    }
    // Safer padding, RSA itself is still quantum-vulnerable
    Cipher modern() throws Exception {
        return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    }
}
