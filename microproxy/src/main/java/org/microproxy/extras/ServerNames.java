package org.microproxy.extras;

import java.util.Locale;
import java.util.regex.Pattern;
import org.microproxy.HostNames;

/**
 * Judges a rule's regular expression for a server's name: can somebody else register a name that it finds, too?
 * {@code bank\\.test} also finds {@code bank.test.evil.example}, and {@code ^api.bank.com$} finds {@code apixbank.com}. What is
 * not understood here counts as such.
 */
final class ServerNames {

    private static final String LABEL = "[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?";
    private static final Pattern NAME = Pattern.compile(LABEL + "(?:\\." + LABEL + ")*\\.?");
    private static final Pattern NUMBERS = Pattern.compile("[0-9.]+");
    private static final Pattern IPV4 = Pattern.compile("[0-9]{1,3}(?:\\.[0-9]{1,3}){3}");
    private static final Pattern IPV6 = Pattern.compile("[0-9a-f:]*:[0-9a-f:]*:[0-9a-f:.]*");
    private static final Pattern SCHEME = Pattern.compile("\\^(?:https?|https\\?|http\\(s\\)\\?|http\\(\\?:s\\)\\?)://");

    private ServerNames() {}

    /** The host that {@code regex} is, if it is only a name or an address, its dots escaped or not; null for a real expression. */
    static String plain(String regex) {
        String s = regex.replace("\\.", ".").replace("\\-", "-").replace("\\[", "[").replace("\\]", "]").toLowerCase(Locale.ROOT);
        String address = s.startsWith("[") && s.endsWith("]") ? s.substring(1, s.length() - 1) : s;
        if (IPV6.matcher(address).matches()) return HostNames.of(address);
        if (NUMBERS.matcher(s).matches()) return IPV4.matcher(s).matches() ? s : null;
        if (!NAME.matcher(s).matches() || s.endsWith(".") && s.indexOf('.') == s.length() - 1) return null;
        return HostNames.of(s);
    }

    /** Whether a {@link #plain} host is an address, which has no subdomains. */
    static boolean isAddress(String host) {
        return host.indexOf(':') >= 0 || IPV4.matcher(host).matches();
    }

    /** Whether {@code regex}, searched for in a host, finds only whole hosts of names that it has. */
    static boolean wholeHost(String regex) {
        int start = start(regex);
        return start > 0 && endsWhole(regex) && scan(regex.substring(start, regex.length() - 1), false) == Scan.END;
    }

    /** The same for a regular expression searched for in {@code host:port}, which may end with the {@code :}. */
    static boolean wholeHostAndPort(String regex) {
        if (wholeHost(regex)) return true;
        int colon = regex.indexOf(':', regex.startsWith("^(?:") ? 4 : 0);
        while (colon > 0 && regex.startsWith("(?:", colon - 2)) colon = regex.indexOf(':', colon + 1);
        int start = start(regex);
        return start > 0 && colon > start && oneBranch(regex) && scan(regex.substring(start, colon), false) == Scan.END
                && quantified(regex, colon + 1) == colon + 1;
    }

    /** Where the host begins in {@code regex}: after a {@code ^}, or the dot before a name; 0 if it may begin anywhere. */
    private static int start(String regex) {
        return regex.startsWith("^") ? 1 : regex.startsWith("\\.") ? 2 : 0;
    }

    /** The same for a regular expression searched for in a URL: its scheme and host are whole. */
    static boolean wholeUrlHost(String regex) {
        String s = regex.replace("\\/", "/").replace("\\:", ":");
        java.util.regex.Matcher scheme = SCHEME.matcher(s);
        if (!scheme.lookingAt() || !oneBranch(s)) return false;
        String rest = s.substring(scheme.end());
        return scan(rest, true) == Scan.SLASH
                || endsWhole(rest) && scan(rest.substring(0, rest.length() - 1), true) == Scan.END;
    }

    /** The same for a regular expression searched for in a request's header lines. */
    static boolean wholeHostField(String regex) {
        String start = "^host: ";
        return regex.regionMatches(true, 0, start, 0, start.length()) && endsWhole(regex)
                && scan(regex.substring(start.length(), regex.length() - 1), false) == Scan.END;
    }

    private static boolean endsWhole(String regex) {
        if (!regex.endsWith("$")) return false;
        int slashes = 0;
        for (int i = regex.length() - 2; i >= 0 && regex.charAt(i) == '\\'; i--) slashes++;
        return slashes % 2 == 0;
    }

    /** Whether {@code regex} has no {@code |} outside of groups: the {@code ^} would be only the first branch's. */
    private static boolean oneBranch(String regex) {
        int depth = 0;
        for (int i = 0; i < regex.length(); i++) {
            char c = regex.charAt(i);
            if (c == '\\') {
                i++;
            } else if (c == '[') {
                i = classEnd(regex, i);
                if (i < 0) return false;
            } else if (c == '(') {
                depth++;
            } else if (c == ')') {
                depth--;
            } else if (c == '|' && depth == 0) {
                return false;
            }
        }
        return true;
    }

    private enum Scan { END, SLASH, UNKNOWN }

    /**
     * Reads {@code s} as a host: names, groups of them, and characters of any number in front of an
     * escaped dot. In a URL it ends with a slash.
     */
    private static Scan scan(String s, boolean url) {
        int depth = 0;
        int i = 0;
        // The last label must be written out: bank\\.com? is also bank.co, and bank\\.[a-z]+ any bank there is.
        boolean varied = false; // the label that is read has a part that may be this or that
        boolean open = false; // and it can be a name's last
        boolean openBranch = false; // in one of the branches read since the last dot outside of groups
        boolean numbers = true; // the label has only digits, as an address does: no name ends like that
        boolean port = false;
        if (s.isEmpty()) return Scan.UNKNOWN;
        while (i < s.length()) {
            char c = s.charAt(i);
            int at = i;
            int end = i + 1;
            boolean any = false; // may be more than one certain character
            boolean dots = false; // a dot among them, or in a URL what ends the host
            if (c == '\\') {
                if (++end > s.length()) return Scan.UNKNOWN;
                char e = s.charAt(i + 1);
                if (e == 'd' || e == 'w') any = true;
                else if (Character.isLetterOrDigit(e)) return Scan.UNKNOWN;
            } else if (c == '[') {
                int close = classEnd(s, i);
                if (close < 0) return Scan.UNKNOWN;
                end = close + 1;
                String in = s.substring(i + 1, close);
                boolean not = in.startsWith("^");
                if (in.indexOf('[') >= 0 || in.contains("&&") || in.matches(".*\\\\[^dw.\\-/\\]\\[].*")) return Scan.UNKNOWN;
                any = true;
                // (A range may have the dot between its ends.)
                boolean odd = in.replaceAll("a-z|A-Z|0-9|\\\\.", "").matches(".*[^^\\[]-[^\\]].*");
                dots = odd || (not ? in.indexOf('.') < 0 || url && (in.indexOf('/') < 0 || in.indexOf('?') < 0) : in.indexOf('.') >= 0
                        || url && (in.indexOf('/') >= 0 || in.indexOf('?') >= 0));
            } else if (c == '.') {
                any = true;
                dots = true;
            } else if (c == '(') {
                if (s.startsWith("(?", i)) {
                    if (!s.startsWith("(?:", i)) return Scan.UNKNOWN;
                    end = i + 3;
                }
                depth++;
                i = end;
                continue;
            } else if (c == ')') {
                if (--depth < 0) return Scan.UNKNOWN;
                boolean dotLast = i >= 2 && s.charAt(i - 1) == '.' && s.charAt(i - 2) == '\\';
                if (repeats(s, end) && !dotLast) return Scan.UNKNOWN;
                i = quantified(s, end);
                if (i > end && !port) {
                    varied = true;
                    numbers = false;
                    open = true;
                }
                continue;
            } else if (c == '|') {
                if (depth == 0) return Scan.UNKNOWN;
                openBranch |= open;
                open = false;
                varied = false;
                numbers = true;
                i = end;
                continue;
            } else if (c == '/' && url) {
                return depth == 0 && quantified(s, end) == end && !open && !openBranch ? Scan.SLASH : Scan.UNKNOWN;
            } else if ("^$*+?{".indexOf(c) >= 0) {
                return Scan.UNKNOWN;
            }
            boolean repeats = repeats(s, end);
            i = quantified(s, end);
            if (dots && (url || !repeats)) return Scan.UNKNOWN;
            String token = s.substring(at, end);
            if (token.equals("\\.")) {
                varied = i > end;
                open = false;
                if (depth == 0) openBranch = false;
                numbers = true;
            } else if (token.equals(":")) {
                port = true;
            } else {
                boolean digits = token.equals("\\d") || token.matches("[0-9]|\\[(?:[0-9]|0-9)+\\]");
                if (port && !digits) return Scan.UNKNOWN;
                numbers &= digits;
                varied |= !port && (any || i > end);
                open = varied && !numbers;
            }
            if (any && repeats) {
                int next = i;
                while (next < s.length() && s.charAt(next) == ')') next = quantified(s, next + 1);
                boolean dot = s.startsWith("\\.", next);
                boolean over = next == s.length() || url && s.charAt(next) == '/';
                if (!dot && (dots || !over)) return Scan.UNKNOWN;
            }
        }
        return depth == 0 && !open && !openBranch ? Scan.END : Scan.UNKNOWN;
    }

    private static boolean repeats(String s, int at) {
        return at < s.length() && "*+{".indexOf(s.charAt(at)) >= 0;
    }

    /** Where the quantifier at {@code at}, if there is one, ends. */
    private static int quantified(String s, int at) {
        if (at >= s.length() || "*+?{".indexOf(s.charAt(at)) < 0) return at;
        int end = at + 1;
        if (s.charAt(at) == '{') {
            int close = s.indexOf('}', at);
            end = close < 0 ? s.length() : close + 1;
        }
        return end < s.length() && (s.charAt(end) == '?' || s.charAt(end) == '+') ? end + 1 : end;
    }

    private static int classEnd(String s, int open) {
        int i = open + 1;
        if (i < s.length() && s.charAt(i) == '^') i++;
        if (i < s.length() && s.charAt(i) == ']') i++;
        for (; i < s.length(); i++) {
            if (s.charAt(i) == '\\') i++;
            else if (s.charAt(i) == ']') return i;
        }
        return -1;
    }
}
