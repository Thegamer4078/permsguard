"""Parser tests: JSON export, YAML export, field aliases, error handling."""
import textwrap

import pytest

from permsguard.parser import ParseError, load_input, parse_export


class TestJsonExport:
    def test_group_count(self, sample_data):
        assert set(sample_data.groups) == {"default", "vip", "helper", "mod", "builder", "admin"}

    def test_group_weight(self, sample_data):
        assert sample_data.groups["vip"].weight == 1000
        assert sample_data.groups["admin"].weight == 50

    def test_inheritance_from_group_nodes(self, sample_data):
        assert sample_data.groups["default"].parents == ["vip"]
        assert sample_data.groups["helper"].parents == ["mod"]
        assert sorted(sample_data.groups["mod"].parents) == ["builder"]
        assert sorted(sample_data.groups["builder"].parents) == ["mod"]

    def test_user_memberships(self, sample_data):
        steve = next(u for u in sample_data.users.values() if u.name == "Steve_VIP")
        assert steve.groups == ["default", "vip"]
        old = next(u for u in sample_data.users.values() if u.name == "OldBuilder99")
        assert old.groups == ["builder", "default"]

    def test_expiry_parsing(self, sample_data):
        steve = next(u for u in sample_data.users.values() if u.name == "Steve_VIP")
        god = next(n for n in steve.nodes if n.key == "essentials.god")
        assert god.expiry == 1700000000
        assert god.is_expired(now=1_800_000_000)
        assert not god.is_expired(now=1_000_000_000)

    def test_context_parsing(self, sample_data):
        admin = sample_data.groups["admin"]
        stop = next(n for n in admin.nodes if n.key == "minecraft.command.stop")
        assert stop.contexts == {"server": "survival"}

    def test_total_nodes(self, sample_data):
        # 7+4+4+4+3+5 group nodes + 0+2+2+2 user nodes
        assert sample_data.total_nodes == 33


class TestYamlExport:
    def test_yaml_parse(self, tmp_path):
        yml = tmp_path / "export.yaml"
        yml.write_text(textwrap.dedent("""\
            groups:
              admin:
                weight: 100
                permissions:
                  - key: essentials.ban
                    value: true
                  - key: minecraft.command.op
                    value: true
            users:
              069a79f4-44e9-4726-a5be-fca90e38aaf5:
                username: Notch
                primaryGroup: admin
                permissions:
                  - key: essentials.god
                    value: true
                    expiry: 1700000000
        """), encoding="utf-8")
        data = parse_export(load_input(yml))
        assert data.groups["admin"].weight == 100
        assert len(data.groups["admin"].nodes) == 2
        user = next(iter(data.users.values()))
        assert user.name == "Notch"
        assert user.groups == ["admin"]
        assert user.nodes[0].expiry == 1700000000

    def test_list_form_with_aliases(self, tmp_path):
        yml = tmp_path / "export2.yaml"
        yml.write_text(textwrap.dedent("""\
            groups:
              mod:
                permissions:
                  - permission: essentials.kick
                    value: true
                    context:
                      server: survival
            users: {}
        """), encoding="utf-8")
        data = parse_export(load_input(yml))
        node = data.groups["mod"].nodes[0]
        assert node.key == "essentials.kick"
        assert node.contexts == {"server": "survival"}


class TestErrors:
    def test_missing_file(self):
        with pytest.raises(ParseError):
            load_input("does/not/exist.json")

    def test_invalid_root(self, tmp_path):
        f = tmp_path / "bad.json"
        f.write_text('["not", "an", "object"]', encoding="utf-8")
        with pytest.raises(ParseError):
            parse_export(load_input(f))
