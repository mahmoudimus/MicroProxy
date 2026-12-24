package org.microproxy;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/** URLs with {@value #SECRET} in their user information, query and fragment, and delimiters anywhere in those. */
public final class SecretUrls {

    /** What no log line or error may show. */
    public static final String SECRET = "S3";

    private static final String[] HOSTS = {"a.example", "a.example:81", "[::1]", "[::1]:81", "a.example:"};
    private static final String[] PATHS = {"", "/", "/x/y", "/@me", "/x/@me/y", "/x@y", "/a:b"};

    private SecretUrls() {}

    /** {@return many of them, the same ones each time} */
    public static List<String> some() {
        Random random = new Random(3986);
        List<String> urls = new ArrayList<>();
        for (int i = 0; i < 20_000; i++) {
            StringBuilder url = new StringBuilder("http://");
            // (A raw delimiter in the user's name cannot be told from one that ends the host; one in a password can.)
            if (random.nextBoolean()) {
                url.append(text(random, "ab.%-")).append(':').append(text(random, "/?#@:&=8.")).append('@');
            } else if (random.nextInt(4) == 0) {
                url.append(text(random, "ab.%-")).append('@');
            }
            url.append(HOSTS[random.nextInt(HOSTS.length)]).append(PATHS[random.nextInt(PATHS.length)]);
            if (random.nextBoolean()) url.append('?').append(text(random, "/?@:&=8."));
            if (random.nextInt(3) == 0) url.append('#').append(text(random, "/?#@:&=8."));
            urls.add(url.toString());
        }
        return urls;
    }

    /** {@link #SECRET} among up to six of {@code others}, and often once more. */
    private static String text(Random random, String others) {
        StringBuilder text = new StringBuilder();
        for (int n = random.nextInt(4); n > 0; n--) text.append(others.charAt(random.nextInt(others.length())));
        text.append(SECRET);
        for (int n = random.nextInt(4); n > 0; n--) text.append(others.charAt(random.nextInt(others.length())));
        return random.nextBoolean() ? text.append(SECRET).toString() : text.toString();
    }
}
