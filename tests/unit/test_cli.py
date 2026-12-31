from apps.backend.cli import SUPPORT_URL, _support_note


def test_support_note_is_aligned_and_has_the_link():
    note = _support_note("utf-8", False)
    assert SUPPORT_URL in note
    assert len({len(line) for line in note.splitlines()}) == 1


def test_support_note_falls_back_to_plain_characters():
    _support_note("cp1252", False).encode("cp1252")
    _support_note(None, False).encode("ascii")
