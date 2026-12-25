"""Inheritance graph tests: transitive paths, users, cycle detection."""
from permsguard.analyzer.inheritance import InheritanceGraph


def get_user(data, name):
    return next(u for u in data.users.values() if u.name == name)


class TestGroupPaths:
    def test_direct_inheritance(self, sample_data):
        g = InheritanceGraph(sample_data)
        paths = g.inheriting_group_paths("vip")
        assert paths == [["default", "vip"]]

    def test_transitive_inheritance(self, sample_data):
        g = InheritanceGraph(sample_data)
        paths = g.inheriting_group_paths("builder")
        assert ["mod", "builder"] in paths
        assert ["helper", "mod", "builder"] in paths

    def test_no_path_for_root_groups(self, sample_data):
        g = InheritanceGraph(sample_data)
        assert g.inheriting_group_paths("admin") == []


class TestUserInheritance:
    def test_user_via_direct_membership(self, sample_data):
        g = InheritanceGraph(sample_data)
        paths = g.inheriting_group_paths("vip")
        users = g.users_inheriting("vip", paths)
        names = {u.name for u, _ in users}
        assert names == {"Steve_VIP", "DevMike", "OldBuilder99"}
        by_name = {u.name: p for u, p in users}
        assert by_name["Steve_VIP"] == ["Steve_VIP", "vip"]
        assert by_name["OldBuilder99"] == ["OldBuilder99", "default", "vip"]

    def test_user_direct_group_target(self, sample_data):
        g = InheritanceGraph(sample_data)
        paths = g.inheriting_group_paths("builder")
        users = g.users_inheriting("builder", paths)
        by_name = {u.name: p for u, p in users}
        assert by_name["OldBuilder99"] == ["OldBuilder99", "builder"]


class TestCycles:
    def test_builder_mod_cycle(self, sample_data):
        g = InheritanceGraph(sample_data)
        cycles = g.find_cycles()
        assert len(cycles) == 1
        cycle = cycles[0]
        assert set(cycle) == {"builder", "mod"}
        assert cycle[0] == min(cycle)  # canonical rotation

    def test_no_false_cycle(self, tmp_path):
        from permsguard.models import Group, ServerData, User

        data = ServerData(
            source_name="t",
            groups={
                "a": Group("a", None, [], []),
                "b": Group("b", None, [], ["a"]),
            },
            users={},
        )
        assert InheritanceGraph(data).find_cycles() == []
