import java.security.MessageDigest;
import org.apache.commons.codec.digest.DigestUtils;
import com.google.common.hash.Hashing;

class HashExamples {
    void digests(byte[] data) throws Exception {
        // ruleid: vascope-java-weak-hash
        MessageDigest.getInstance("MD5");
        // ruleid: vascope-java-weak-hash
        MessageDigest.getInstance("sha-1", "SUN");
        // ruleid: vascope-java-weak-hash
        DigestUtils.md5Hex(data);
        // ruleid: vascope-java-weak-hash
        Hashing.sha1();
        final String weakAlgorithm = "MD5";
        // ruleid: vascope-java-weak-hash
        MessageDigest.getInstance(weakAlgorithm);
        // ok: vascope-java-weak-hash
        MessageDigest.getInstance("SHA-256");
        // ok: vascope-java-weak-hash
        MessageDigest.getInstance("SHA-512");
        // ok: vascope-java-weak-hash
        DigestUtils.sha256Hex(data);
    }
}
