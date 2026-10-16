import java.security.Signature;

public class SignatureAlgos {
    Signature rsa() throws Exception {
        return Signature.getInstance("SHA256withRSA");
    }
    Signature ec() throws Exception {
        return Signature.getInstance("SHA256withECDSA");
    }
}
