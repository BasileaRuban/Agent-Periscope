"""Drives the real program in a real browser: uv run --group e2e pytest tests/e2e"""
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

import pytest

sync_api = pytest.importorskip("playwright.sync_api")
expect = sync_api.expect


@pytest.fixture(scope="module")
def home(tmp_path_factory):
    return tmp_path_factory.mktemp("periscope-home")


@pytest.fixture(scope="module")
def url(home):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    # Empty agent folders keep the developer's own sessions out of the test.
    env = {**os.environ, "PERISCOPE_HOME": str(home), "CLAUDE_CONFIG_DIR": str(home / "none"), "CODEX_HOME": str(home / "none"),
           "COPILOT_HOME": str(home / "none"), "PYTHONUTF8": "1"}
    server = subprocess.Popen([sys.executable, "-m", "apps.backend.cli", "--no-browser", "--no-notifications", "--port", str(port)], env=env)
    base = f"http://127.0.0.1:{port}/"
    for _ in range(80):
        try:
            key = json.loads((home / "endpoint.json").read_text("utf-8"))["token"]
            ask = urllib.request.Request(base + "api/v1/system", headers={"X-Periscope-Token": key})
            if json.load(urllib.request.urlopen(ask, timeout=1))["system"]:
                break
        except OSError:
            pass
        time.sleep(0.25)
    else:
        server.kill()
        raise RuntimeError("Periscope did not start")
    demo = ("from integrations.agent_sdk import Agent\n"
            "with Agent('demo-bot').session('demo') as s:\n"
            "    for i in range(6):\n"
            "        with s.tool('search', 'same query'): pass\n")
    subprocess.run([sys.executable, "-c", demo], env=env, check=True)
    yield base
    server.kill()
    server.wait()


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        for channel in ("msedge", "chrome", None):
            try:
                b = p.chromium.launch(channel=channel)
                break
            except sync_api.Error:
                continue
        else:
            pytest.skip("No Chromium browser found. Run: uv run --group e2e playwright install chromium")
        yield b
        b.close()


@pytest.fixture
def page(browser, url, home):
    context = browser.new_context(viewport={"width": 1440, "height": 900}, base_url=url)
    key = json.loads((home / "endpoint.json").read_text("utf-8"))["token"]
    context.add_init_script(f"localStorage.setItem('periscope-key', '{key}')")
    page = context.new_page()
    page.set_default_timeout(8000)
    problems, hosts = [], set()
    page.on("console", lambda m: problems.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: problems.append(str(e)))
    page.on("request", lambda r: hosts.add(r.url.split("/")[2]))
    yield page
    context.close()
    assert not problems
    assert hosts <= {url.split("/")[2]}  # nothing may leave this computer


@pytest.mark.parametrize("name", ["overview", "agents", "commands", "processes", "files", "network", "graph", "security", "behaviour", "policies", "approvals", "system"])
def test_every_screen_opens(page, name):
    page.goto("/#/" + name)
    page.locator("#view .panel, #view .table-wrap, #view .graph").first.wait_for()
    expect(page.locator("#link")).to_have_text("Live, on this computer only")


def test_theme_is_remembered(page):
    page.goto("/")
    assert page.get_attribute("html", "data-theme") == "dark"
    page.click("#theme-btn")
    page.reload()
    assert page.get_attribute("html", "data-theme") == "light"


def test_alert_evidence_and_graph(page):
    page.goto("/#/security")
    page.locator("tr[data-open]", has_text="search").first.click()
    expect(page.locator("#drawer")).to_contain_text("Evidence")
    page.locator("#drawer .list .linkish").first.click()
    expect(page.locator("#drawer")).to_contain_text("Full record")
    page.goto("/#/graph/demo-bot%3Ademo")
    page.locator(".g-node[aria-label^='tool:']").first.focus()
    page.keyboard.press("Enter")
    expect(page.locator("#drawer")).to_contain_text("Agent tool call")


def test_policy_edit_and_restore(page):
    page.goto("/#/policies")
    page.click("[data-edit=net-deny]")
    page.fill("[name='p:deny']", "blocked.example")
    page.click("dialog .primary")
    expect(page.locator("#toasts")).to_contain_text("Saved")
    page.click("[data-edit=net-deny]")
    assert page.input_value("[name='p:deny']") == "blocked.example"
    page.select_option("[name=roll]", index=1)
    page.click("dialog .primary")
    expect(page.locator("#toasts")).to_contain_text("Restored")


def test_control_needs_control_mode(page):
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)  # periscope-e2e-child"])
    try:
        page.goto("/#/processes")
        page.fill("#view input[type=search]", "periscope-e2e-child")
        page.locator(f"tr[data-open^='process:{child.pid}-']").click()
        page.click("[data-do=terminate]")
        expect(page.locator("dialog")).to_contain_text("Observe mode is on")
        page.click("dialog .primary")
        expect(page.locator("#toasts")).to_contain_text("nothing was done")
        assert child.poll() is None
        page.click("#mode")
        page.click("dialog .primary")
        expect(page.locator("#mode")).to_have_text("Control mode")
        page.click("[data-do=terminate]")
        page.click("dialog .danger")
        expect(page.locator("#toasts")).to_contain_text("Terminate succeeded")
        child.wait(5)
    finally:
        child.kill()


def test_fits_a_phone(page):
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto("/")
    page.locator(".log-row").first.wait_for()
    assert page.evaluate("document.documentElement.scrollWidth") <= 390


def test_page_is_locked_without_the_key_and_opens_with_the_link(browser, url, home):
    context = browser.new_context(base_url=url)
    page = context.new_page()
    page.goto("/")
    expect(page.locator("#locked")).to_be_visible()
    key = json.loads((home / "endpoint.json").read_text("utf-8"))["token"]
    assert key not in page.content()
    page = context.new_page()
    page.goto(f"/#key={key}&to=security")
    expect(page.locator("#title")).to_have_text("Security Centre")
    expect(page.locator("#link")).to_contain_text("Live")
    assert key not in page.url and page.locator("#locked").count() == 0
    context.close()


def test_export_downloads_a_file(page):
    page.goto("/#/system")
    with page.expect_download() as got:
        page.click("[data-export=csv]")
    assert got.value.suggested_filename.endswith(".csv")


def test_recovery_key_and_password_from_the_screen(page, home):
    page.goto("/#/system")
    page.click("[data-enc=password]")  # asks for a recovery key first
    page.click("#dialog >> text=Show the key")
    code = page.locator("#rkey").inner_text()
    assert len(code) == 39
    page.click("#dialog >> text=I have saved it")
    page.fill("#dialog [name=new]", "sample password one")
    page.fill("#dialog [name=again]", "sample password one")
    page.click("#dialog >> text=Save")
    page.locator("[data-enc=remove]").click()
    assert code not in page.content()
    page.fill("#dialog [name=current]", "sample password one")
    page.click("#dialog button:text-is('Turn off')")
    expect(page.locator("[data-enc=remove]")).to_have_count(0)
    saved = json.loads((home / "database.key").read_text("utf-8"))
    assert saved["recovery"] and saved["windows"] and not saved["password"]
    assert (home / "periscope.db").read_bytes()[:6] != b"SQLite"


def test_agents_show_their_folder(page):
    page.goto("/#/agents")
    row = page.locator("#t tr", has_text="demo-bot").first
    folder = row.locator("td").nth(1).locator("span")
    expect(folder).to_have_text(os.path.basename(os.getcwd()))
    assert folder.get_attribute("title").lower() == os.getcwd().lower()
    assert row.locator("td").first.bounding_box()["width"] > 150  # the name keeps its room
