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
