// Negative fixture: words like RSA, MD5 and AES appear here, but nothing is used.
public class SafeNoCrypto {
    private static final String NOTE = "We do not use RSA, MD5 or Cipher.getInstance here";
    private int rsaCount = 0;
    int aesLikeName(int keyPairs) {
        return keyPairs + rsaCount;
    }
}
class SafeLookalikes {
    String padding = "NoPadding";
    String mode = "ECB";
    byte[] zeros = new byte[16];
    String hash = "md5";
    int sizeOfRsaKey = 1024;
}
