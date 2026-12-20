import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKeyFactory;

class CryptographyExamples {
    void algorithms() throws Exception {
        // ruleid: vascope-java-weak-cryptography
        Cipher.getInstance("DES/CBC/PKCS5Padding");
        // ruleid: vascope-java-weak-cryptography
        Cipher.getInstance("AES/ECB/PKCS5Padding");
        // ruleid: vascope-java-weak-cryptography
        Cipher.getInstance("rc4", "SunJCE");
        // ruleid: vascope-java-weak-cryptography
        KeyGenerator.getInstance("DESede");
        // ruleid: vascope-java-weak-cryptography
        SecretKeyFactory.getInstance("PBEWithMD5AndDES");
        final String legacyAlgorithm = "DES/CBC/PKCS5Padding";
        // ruleid: vascope-java-weak-cryptography
        Cipher.getInstance(legacyAlgorithm);
        // ok: vascope-java-weak-cryptography
        Cipher.getInstance("AES/GCM/NoPadding");
        // ok: vascope-java-weak-cryptography
        KeyGenerator.getInstance("AES");
        // ok: vascope-java-weak-cryptography
        Cipher.getInstance("ChaCha20-Poly1305");
    }
}
