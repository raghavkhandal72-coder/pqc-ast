// Clean fixture.
import java.security.MessageDigest;
import javax.crypto.Cipher;

class Crypto {
    void modern() throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        String kem = "ML-KEM-768";
    }
}
