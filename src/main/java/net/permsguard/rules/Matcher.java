package net.permsguard.rules;

import java.util.Collection;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/** Pattern matching helpers: wildcards, regex hints and admin keywords. */
public final class Matcher {

    private static final Map<String, Pattern> PATTERN_CACHE = new ConcurrentHashMap<>();

    private Matcher() {
    }

    /**
     * Match a permission key against a pattern.
     * Plain patterns use fnmatch semantics ('*' = any characters, including dots);
     * a {@code re:} prefix switches to raw regular expressions.
     */
    public static boolean wildcardMatch(String key, String pattern) {
        String p = pattern.trim();
        if (p.startsWith("re:")) {
            try {
                return PATTERN_CACHE.computeIfAbsent(p, x -> Pattern.compile(x.substring(3)))
                        .matcher(key).find();
            } catch (IllegalArgumentException e) {
                return false;
            }
        }
        return PATTERN_CACHE.computeIfAbsent(p, Matcher::wildcardToRegex)
                .matcher(key).matches();
    }

    /** fnmatch-style: '*' matches any characters (dots included), everything else literal. */
    private static Pattern wildcardToRegex(String pattern) {
        StringBuilder sb = new StringBuilder("^");
        for (int i = 0; i < pattern.length(); i++) {
            char c = pattern.charAt(i);
            if (c == '*') {
                sb.append(".*");
            } else {
                sb.append(Pattern.quote(String.valueOf(c)));
            }
        }
        sb.append("$");
        return Pattern.compile(sb.toString());
    }

    public static boolean matchesAny(String key, Collection<String> patterns) {
        for (String p : patterns) {
            if (wildcardMatch(key, p)) {
                return true;
            }
        }
        return false;
    }

    /** True when the key itself contains a '*' wildcard anywhere. */
    public static boolean isWildcardKey(String key) {
        return key.indexOf('*') >= 0;
    }

    /**
     * True when {@code keyword} appears in {@code key} as a dot-separated segment.
     * Examples: op -> minecraft.command.op; lp -> lp.user.x; ban -> essentials.banip is FALSE.
     */
    public static boolean keywordInKey(String keyword, String key) {
        String kw = keyword.toLowerCase().trim();
        kw = kw.replace("*", "").replace(".", "");
        if (kw.isEmpty()) {
            return key.equals("*");
        }
        String k = key.toLowerCase();
        if (k.endsWith("." + kw) || k.equals(kw)) {
            return true;
        }
        int dot = k.indexOf('.');
        String firstSegment = dot < 0 ? k : k.substring(0, dot);
        return firstSegment.equals(kw);
    }
}
