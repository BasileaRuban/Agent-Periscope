import json
import pytest

from integrations.signatures import identify, process_kind
from engine.event_normalizer.redact import clean, redact


@pytest.mark.parametrize("text,secret", [
    ("tool --password hunter2secret run", "hunter2secret"),
    ("tool --api-key=abcd1234efgh", "abcd1234efgh"),
    ('app --token "two words"', "two words"),
    ("GITHUB_TOKEN=abc123def456 npm publish", "abc123def456"),
    ("curl -H 'Authorization: Bearer abcdefghijklmnop'", "abcdefghijklmnop"),
    ("psql postgres://admin:s3cr3t@db/app", "s3cr3t"),
    ("echo " + "sk-ant-" + "x" * 20, "x" * 20),
    ("git clone https://" + "ghp_" + "y" * 30 + "@github.com/x", "y" * 30),
    ("AKIA" + "Z" * 16, "Z" * 16),
])
def test_secrets_are_masked(text, secret):
    out, kinds = redact(text)
    assert secret not in out and kinds


@pytest.mark.parametrize("text", [
    "python main.py --verbose", "git commit -m 'update token handling'", "tool --token $env:TOKEN", "API_KEY=${KEY} run",
    "ls C:\\password\\files", "tool --password --help",
])
def test_ordinary_commands_are_untouched(text):
    assert redact(text) == (text, [])


def test_nested_values_are_cleaned():
    assert "hunter2x" not in str(clean({"a": [{"b": "--password hunter2x"}]}))


@pytest.mark.parametrize("name,exe,cmd,expected", [
    ("claude.exe", r"C:\Users\me\.vscode\extensions\anthropic.claude-code-2\resources\native-binary\claude.exe", "", "claude-code"),
    ("claude.exe", r"C:\Program Files\WindowsApps\Claude_1.0\app\claude.exe", "", "claude-desktop"),
    ("node.exe", "", r"node C:\npm\node_modules\@openai\codex\bin\codex.js", "codex"),
    ("node.exe", "", r"node C:\npm\node_modules\@google\gemini-cli\dist\index.js", "gemini-cli"),
    ("python.exe", "", "python -m crewai run", "crewai"),
    ("node.exe", "", "node server.js", None),
    ("python.exe", "", "python raider.py", None),
])
def test_agent_identification(name, exe, cmd, expected):
    found = identify(name, exe, cmd)
    assert (found and found["id"]) == expected
    assert not found or found["evidence"]


def test_custom_agent_rule():
    assert identify("python.exe", "", "python my_bot.py", ["My bot = my_bot.py"])["name"] == "My bot"
    assert process_kind("python3.12.exe") == "runtime"


@pytest.mark.parametrize("text", [
    'curl -d {"user":"a","password":"SAMPLE-value-1"}', 'curl -d "{\\"api_key\\":\\"SAMPLE-value-1\\"}"', "curl -s -u bob:SAMPLE-value-1 https://example.test",
    "app --pass SAMPLE-value-1", "x AccountKey=SAMPLE-value-1;y", "Server=a;Uid=b;Pwd=SAMPLE-value-1;", "https://example.test/f?sv=1&sig=SAMPLE-value-1",
    "Authorization: Basic U0FNUExFLXZhbHVlLTE=", "x " + "gl" + "pat-" + "SAMPLEvalue1" * 2, "x " + "np" + "m_" + "SAMPLEvalue1" * 3,
])
def test_more_secret_forms_are_masked(text):
    from engine.event_normalizer.redact import redact
    out, found = redact(text)
    assert "SAMPLE" not in out and "U0FN" not in out and found
    assert redact(out) == (out, [])  # masking twice changes nothing


@pytest.mark.parametrize("text", ["PWD=/home/x npm test", "git commit -m 'token: fix'", "curl -u $USER:$PASS https://x", '{"token": "$TOKEN"}', "pytest --passthrough x", "https://x/?key=1&page=2"])
def test_ordinary_text_is_left_alone(text):
    from engine.event_normalizer.redact import redact
    assert redact(text) == (text, [])


def test_own_link_is_hidden_without_an_alert():
    from engine.event_normalizer.redact import redact
    out, found = redact("msedge.exe http://127.0.0.1:7717/#key=" + "a1" * 20)
    assert "a1a1" not in out and not found


def test_old_history_is_masked_once_and_removed_from_the_file(engine):
    from pathlib import Path

    from engine.event_normalizer.remask import remask
    old = '{"password":"SAMPLE-value-1"}'
    engine.store.write("INSERT INTO processes(piid,cmdline) VALUES('p',?)", (old,))
    engine.store.write("INSERT INTO events(event_id,attrs) VALUES('e',?)", (json.dumps({"deep": [{"cmd": old}], "n": 1}),))
    assert remask(engine.store) == 2 and remask(engine.store) == 0
    assert engine.store.one("SELECT attrs FROM events")["attrs"]["n"] == 1
    assert not any(b"SAMPLE-value-1" in f.read_bytes() for f in Path(engine.store.path).parent.glob("periscope.db*"))
