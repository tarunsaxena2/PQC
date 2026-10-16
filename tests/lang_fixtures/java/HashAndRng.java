import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Random;

public class HashAndRng {
    void hashes() throws Exception {
        MessageDigest a = MessageDigest.getInstance("MD5");
        MessageDigest b = MessageDigest.getInstance("SHA-1");
        MessageDigest c = MessageDigest.getInstance("SHA-256");
    }
    int weakToken() {
        Random r = new Random();
        return r.nextInt();
    }
    byte[] strongToken() {
        SecureRandom sr = new SecureRandom();   // safe: not reported
        byte[] b = new byte[16];
        sr.nextBytes(b);
        return b;
    }
}
