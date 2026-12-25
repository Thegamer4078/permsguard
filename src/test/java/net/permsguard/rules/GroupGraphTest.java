package net.permsguard.rules;

import net.permsguard.SampleData;
import net.permsguard.model.HolderSnapshot;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GroupGraphTest {

    private final GroupGraph graph = new GroupGraph(SampleData.holders());

    @Test
    void directInheritancePath() {
        assertEquals(List.of(List.of("default", "vip")), graph.inheritingGroupPaths("vip", 25, 10));
    }

    @Test
    void transitiveInheritancePaths() {
        List<List<String>> paths = graph.inheritingGroupPaths("builder", 25, 10);
        assertTrue(paths.contains(List.of("mod", "builder")));
        assertTrue(paths.contains(List.of("helper", "mod", "builder")));
    }

    @Test
    void noPathForRootGroups() {
        assertTrue(graph.inheritingGroupPaths("admin", 25, 10).isEmpty());
    }

    @Test
    void usersInheritViaDirectMembership() {
        List<GroupGraph.UserPath> users = graph.usersInheriting(
                "vip", graph.inheritingGroupPaths("vip", 25, 10), 50);
        assertEquals(3, users.size());
        for (GroupGraph.UserPath up : users) {
            switch (up.user().name()) {
                case "Steve_VIP" -> assertEquals(List.of("Steve_VIP", "vip"), up.path());
                case "OldBuilder99" -> assertEquals(List.of("OldBuilder99", "default", "vip"), up.path());
                case "DevMike" -> assertEquals(List.of("DevMike", "default", "vip"), up.path());
                default -> throw new AssertionError("unexpected user " + up.user().name());
            }
        }
    }

    @Test
    void userDirectGroupTarget() {
        List<GroupGraph.UserPath> users = graph.usersInheriting(
                "builder", graph.inheritingGroupPaths("builder", 25, 10), 50);
        GroupGraph.UserPath old = users.stream()
                .filter(u -> u.user().name().equals("OldBuilder99")).findFirst().orElseThrow();
        assertEquals(List.of("OldBuilder99", "builder"), old.path());
    }

    @Test
    void builderModCycleDetectedAndCanonical() {
        List<List<String>> cycles = graph.findCycles();
        assertEquals(1, cycles.size());
        List<String> cycle = cycles.get(0);
        assertTrue(cycle.contains("builder") && cycle.contains("mod"));
        assertEquals("builder", cycle.get(0)); // canonical rotation: smallest first
    }

    @Test
    void acyclicGraphHasNoCycles() {
        HolderSnapshot a = SampleData.group("a", null, List.of());
        HolderSnapshot b = SampleData.group("b", null, List.of("a"));
        assertTrue(new GroupGraph(List.of(a, b)).findCycles().isEmpty());
    }
}
