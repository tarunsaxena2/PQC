import java.security.SecureRandom;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class HardcodedSecrets {
    SecretKeySpec literalKey() {
        return new SecretKeySpec("0123456789abcdef".getBytes(), "AES");
    }
    SecretKeySpec arrayKey() {
        return new SecretKeySpec(new byte[] {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, "AES");
    }
    SecretKeySpec decodedKey() {
        return new SecretKeySpec(java.util.Base64.getDecoder().decode("MDEyMzQ1Njc4OWFiY2RlZg=="), "AES");
    }
    SecretKeySpec fineKey(byte[] raw) {
        return new SecretKeySpec(raw, "AES");
    }
    IvParameterSpec staticIv() {
        return new IvParameterSpec("0000000000000000".getBytes());
    }
    IvParameterSpec zeroIv() {
        return new IvParameterSpec(new byte[16]);
    }
    GCMParameterSpec staticNonce() {
        return new GCMParameterSpec(128, new byte[12]);
    }
    IvParameterSpec randomIv() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        return new IvParameterSpec(iv);
    }
}
