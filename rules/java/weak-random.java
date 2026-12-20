import java.util.Random;
import java.util.SplittableRandom;
import java.util.concurrent.ThreadLocalRandom;
import java.security.SecureRandom;

class RandomExamples {
    void random() throws Exception {
        // ruleid: vascope-java-predictable-random
        new Random().nextLong();
        // ruleid: vascope-java-predictable-random
        Math.random();
        // ruleid: vascope-java-predictable-random
        ThreadLocalRandom.current().nextInt();
        // ruleid: vascope-java-predictable-random
        new SplittableRandom().nextLong();
        // ok: vascope-java-predictable-random
        new SecureRandom().nextLong();
        // ok: vascope-java-predictable-random
        SecureRandom.getInstanceStrong().nextLong();
    }
}
