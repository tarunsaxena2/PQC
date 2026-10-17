package util;

import javax.crypto.Cipher;

public class CryptoUtil {
    public static Cipher aesCipher() throws Exception {
        return Cipher.getInstance("AES/ECB/PKCS5Padding");
    }

    public static Cipher again() throws Exception {
        return aesCipher();
    }
}
