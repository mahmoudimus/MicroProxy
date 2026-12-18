package io.github.mahmoudimus.zstd.encoder;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Random;

/** Data of every kind the encoder treats differently. */
final class Inputs {

    private Inputs() {}

    static byte[] text(int size, long seed) {
        Random random = new Random(seed);
        String[] words = {"window", "frame", "block", "literal", "match", "offset", "table", "state", "the", "of", "and", "a"};
        StringBuilder text = new StringBuilder();
        while (text.length() < size) {
            text.append(words[(int) (Math.pow(random.nextDouble(), 2) * words.length)]).append(random.nextInt(9) == 0 ? ".\n" : " ");
            if (random.nextInt(20) == 0) text.append(random.nextInt(100_000)).append(' ');
        }
        return text.substring(0, size).getBytes(StandardCharsets.US_ASCII);
    }

    static byte[] random(int size, long seed) {
        byte[] data = new byte[size];
        new Random(seed).nextBytes(data);
        return data;
    }

    /** Bytes without repeats to speak of, the first of them common, the last rare. */
    static byte[] skewed(int size, int symbols, double power, long seed) {
        Random random = new Random(seed);
        byte[] data = new byte[size];
        for (int i = 0; i < size; i++) data[i] = (byte) (Math.pow(random.nextDouble(), power) * symbols);
        return data;
    }

    /** As many of each byte as Fibonacci's numbers say, for which the best code has very long codes. */
    static byte[] fibonacci(int size) {
        byte[] data = new byte[size];
        int at = 0;
        for (int a = 1, b = 1, symbol = 0; at < size; symbol++) {
            int n = Math.min(a, size - at);
            Arrays.fill(data, at, at + n, (byte) symbol);
            at += n;
            b += a;
            a = b - a;
        }
        Random random = new Random(1);
        for (int i = size - 1; i > 0; i--) {
            int j = random.nextInt(i + 1);
            byte swap = data[i];
            data[i] = data[j];
            data[j] = swap;
        }
        return data;
    }

    /** Text, noise, runs and copies of what came before, one after the other. */
    static byte[] mixed(int size, long seed) {
        Random random = new Random(seed);
        byte[] data = new byte[size];
        int at = 0;
        while (at < size) {
            int length = Math.min(size - at, 1 + random.nextInt(random.nextInt(4) == 0 ? 60_000 : 900));
            switch (random.nextInt(5)) {
                case 0 -> System.arraycopy(random(length, random.nextLong()), 0, data, at, length);
                case 1 -> Arrays.fill(data, at, at + length, (byte) random.nextInt(256));
                case 2 -> System.arraycopy(text(length, random.nextLong()), 0, data, at, length);
                default -> {
                    int from = at == 0 ? 0 : random.nextInt(at);
                    for (int i = 0; i < length; i++) data[at + i] = data[from + i];
                }
            }
            at += length;
        }
        return data;
    }

    static Map<String, byte[]> all() {
        Map<String, byte[]> all = new LinkedHashMap<>();
        for (int size : new int[] {0, 1, 2, 3, 8, 9, 10, 31, 32, 63, 100, 255, 256, 257, 1023, 1024, 4095, 4096, 65_791, 65_792, 131_072,
            131_073, 300_000}) {
            all.put("text " + size, text(size, size));
            all.put("random " + size, random(size, size));
            all.put("zeros " + size, new byte[size]);
            all.put("mixed " + size, mixed(size, size));
            all.put("skewed " + size, skewed(size, 256, 6, size));
        }
        for (int symbols : new int[] {2, 3, 4, 16, 100, 128, 129, 130, 200, 256}) {
            all.put("bytes below " + symbols, skewed(50_000, symbols, 2, symbols));
            all.put("few bytes below " + symbols, skewed(600, symbols, 4, symbols));
        }
        for (int symbols : new int[] {2, 4, 16, 64, 128}) all.put("evenly below " + symbols, skewed(20_000, symbols, 1, 1));
        byte[] even = new byte[4096];
        for (int i = 0; i < even.length; i++) even[i] = (byte) (i * 11 % 64);
        all.put("as many of each", even);
        for (int literals : new int[] {31, 32, 33, 4095, 4096, 4097}) {
            byte[] once = random(literals, literals);
            all.put("twice " + literals, concat(once, once));
        }
        all.put("fibonacci", fibonacci(100_000));
        all.put("two sizes of literals", concat(skewed(9_000, 40, 3, 1), skewed(40_000, 40, 3, 2)));
        all.put("large text", text(3_000_000, 5));
        all.put("large mixed", mixed(5_000_000, 6));
        return all;
    }

    static byte[] concat(byte[] a, byte[] b) {
        byte[] both = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, both, a.length, b.length);
        return both;
    }
}
