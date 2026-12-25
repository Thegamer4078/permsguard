package net.permsguard.score;

import net.permsguard.model.Finding;
import net.permsguard.model.HolderType;
import net.permsguard.model.Severity;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ScorerTest {

    private static Finding of(Severity s) {
        return new Finding("test", s, "x", HolderType.GROUP, "x", HolderType.GROUP,
                "some.node", "m", "r", "f", null, Map.of(), null, List.of());
    }

    @Test
    void cleanServerScores100() {
        assertEquals(100, Scorer.compute(List.of(), null, null));
    }

    @Test
    void singleCriticalCostsTwelve() {
        assertEquals(88, Scorer.compute(List.of(of(Severity.CRITICAL)), null, null));
    }

    @Test
    void capsPreventOneClassFromZeroingTheScore() {
        // 10 criticals would cost 120 raw, but cap is 40
        List<Finding> ten = List.of(of(Severity.CRITICAL), of(Severity.CRITICAL), of(Severity.CRITICAL),
                of(Severity.CRITICAL), of(Severity.CRITICAL), of(Severity.CRITICAL), of(Severity.CRITICAL),
                of(Severity.CRITICAL), of(Severity.CRITICAL), of(Severity.CRITICAL));
        assertEquals(60, Scorer.compute(ten, null, null));
    }

    @Test
    void sampleIsTenAndGradeF() {
        // mirrors the archived sample export: 10 critical, 11 high, 8 medium
        List<Finding> sample = new java.util.ArrayList<>();
        for (int i = 0; i < 10; i++) sample.add(of(Severity.CRITICAL));
        for (int i = 0; i < 11; i++) sample.add(of(Severity.HIGH));
        for (int i = 0; i < 8; i++) sample.add(of(Severity.MEDIUM));
        assertEquals(10, Scorer.compute(sample, null, null));
        assertEquals("F", Scorer.grade(10));
    }

    @Test
    void grades() {
        assertEquals("A", Scorer.grade(95));
        assertEquals("B", Scorer.grade(80));
        assertEquals("C", Scorer.grade(65));
        assertEquals("D", Scorer.grade(45));
        assertEquals("F", Scorer.grade(0));
    }
}
