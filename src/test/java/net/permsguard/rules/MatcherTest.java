package net.permsguard.rules;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MatcherTest {

    @Test
    void exactMatch() {
        assertTrue(Matcher.wildcardMatch("essentials.ban", "essentials.ban"));
    }

    @Test
    void trailingWildcardMatchesChildren() {
        assertTrue(Matcher.wildcardMatch("essentials.ban", "essentials.*"));
        assertTrue(Matcher.wildcardMatch("essentials.spawn.*", "essentials.*"));
        assertTrue(Matcher.wildcardMatch("luckperms.user.permission.set", "luckperms.*"));
    }

    @Test
    void bareStarMatchesEverything() {
        assertTrue(Matcher.wildcardMatch("anything.at.all", "*"));
        assertTrue(Matcher.wildcardMatch("*", "*"));
    }

    @Test
    void noPartialPrefixMatch() {
        assertFalse(Matcher.wildcardMatch("essentials.banip", "essentials.ban"));
        assertFalse(Matcher.wildcardMatch("myplugin.x", "essentials.*"));
    }

    @Test
    void regexHint() {
        assertTrue(Matcher.wildcardMatch("essentials.ban", "re:essentials\\.(ban|mute)"));
        assertFalse(Matcher.wildcardMatch("essentials.fly", "re:essentials\\.(ban|mute)"));
    }

    @Test
    void isWildcardKey() {
        assertTrue(Matcher.isWildcardKey("*"));
        assertTrue(Matcher.isWildcardKey("essentials.*"));
        assertFalse(Matcher.isWildcardKey("essentials.ban"));
        assertFalse(Matcher.isWildcardKey("group.vip"));
    }

    @Test
    void keywordTrailingSegment() {
        assertTrue(Matcher.keywordInKey("op", "minecraft.command.op"));
        assertTrue(Matcher.keywordInKey("give", "minecraft.command.give"));
        assertTrue(Matcher.keywordInKey("ban", "essentials.ban"));
    }

    @Test
    void keywordFirstSegment() {
        assertTrue(Matcher.keywordInKey("lp", "lp.user.permission.set"));
        assertTrue(Matcher.keywordInKey("luckperms", "luckperms.user.permission.set"));
    }

    @Test
    void keywordNoFalsePositives() {
        assertFalse(Matcher.keywordInKey("ban", "essentials.banip"));
        assertFalse(Matcher.keywordInKey("op", "essentials.openia"));
        assertFalse(Matcher.keywordInKey("give", "essentials.givenick"));
    }

    @Test
    void keywordWildcardForms() {
        assertTrue(Matcher.keywordInKey("lp.*", "lp.user.x"));
    }
}
