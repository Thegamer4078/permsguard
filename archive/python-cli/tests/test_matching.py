"""Unit tests for the wildcard/keyword matching helpers."""
from permsguard.utils.matching import is_wildcard_key, keyword_in_key, matches_any, wildcard_match


class TestWildcardMatch:
    def test_exact_match(self):
        assert wildcard_match("essentials.ban", "essentials.ban")

    def test_trailing_wildcard_matches_children(self):
        assert wildcard_match("essentials.ban", "essentials.*")
        assert wildcard_match("essentials.spawn.*", "essentials.*")
        assert wildcard_match("luckperms.user.permission.set", "luckperms.*")

    def test_bare_star_matches_everything(self):
        assert wildcard_match("anything.at.all", "*")
        assert wildcard_match("*", "*")

    def test_no_partial_prefix_match(self):
        assert not wildcard_match("essentials.banip", "essentials.ban")
        assert not wildcard_match("myplugin.x", "essentials.*")

    def test_regex_hint(self):
        assert wildcard_match("essentials.ban", r"re:essentials\.(ban|mute)")
        assert not wildcard_match("essentials.fly", r"re:essentials\.(ban|mute)")


class TestMatchesAny:
    def test_any(self):
        assert matches_any("worldedit.wand", ["bukkit.*", "worldedit.*"])
        assert not matches_any("essentials.home", ["worldedit.*", "bukkit.*"])


class TestIsWildcardKey:
    def test_true(self):
        assert is_wildcard_key("*")
        assert is_wildcard_key("essentials.*")
        assert is_wildcard_key("essentials.spawn.*")

    def test_false(self):
        assert not is_wildcard_key("essentials.ban")
        assert not is_wildcard_key("group.vip")


class TestKeywordInKey:
    def test_trailing_segment(self):
        assert keyword_in_key("op", "minecraft.command.op")
        assert keyword_in_key("give", "minecraft.command.give")
        assert keyword_in_key("ban", "essentials.ban")

    def test_first_segment(self):
        assert keyword_in_key("lp", "lp.user.permission.set")
        assert keyword_in_key("luckperms", "luckperms.user.permission.set")

    def test_no_false_positives(self):
        assert not keyword_in_key("ban", "essentials.banip")
        assert not keyword_in_key("op", "essentials.openia")
        assert not keyword_in_key("give", "essentials.givenick")

    def test_wildcard_keyword_forms(self):
        assert keyword_in_key("lp.*", "lp.user.x")
