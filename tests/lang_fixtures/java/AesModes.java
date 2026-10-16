import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;

public class AesModes {
    void ecb() throws Exception {
        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
    }
    void gcm() throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
    }
    void keys() throws Exception {
        KeyGenerator k = KeyGenerator.getInstance("AES");
        k.init(128);
    }
}
