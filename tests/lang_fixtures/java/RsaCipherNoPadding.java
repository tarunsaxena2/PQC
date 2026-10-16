import javax.crypto.Cipher;

public class RsaCipherNoPadding {
    byte[] textbook(java.security.PublicKey k, byte[] m) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, k);
        return c.doFinal(m);
    }
}
