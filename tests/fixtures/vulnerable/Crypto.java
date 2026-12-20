// Intentionally vulnerable fixture.
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;

class Crypto {
    void legacy() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(1024);
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        Cipher des = Cipher.getInstance("DES/ECB/PKCS5Padding");
        Cipher blowfish = Cipher.getInstance("Blowfish");
    }
}
