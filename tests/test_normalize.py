import os
import pytest
from harness.normalize import (
    MAX_REDIRECTS,
    NormalizeError,
    ResolvedPath,
    command_allowed,
    domain_allowed,
    parse_fetch_url,
    path_matches,
    redirect_url,
    resolve_path,
    resolve_public,
    split_command,
    system_resolver,
)
from harness.policy import ShellRule

@pytest.fixture
def ws(tmp_path):
    root = tmp_path / "ws"
    (root / "src").mkdir(parents=True)
    (tmp_path / "outside").mkdir()
    (tmp_path / "ws-evil").mkdir()
    return root

def code_of(call, *args, **kwargs):
    with pytest.raises(NormalizeError) as info:
        call(*args, **kwargs)
    return info.value.code

# ---------- resolve_path ----------

def test_relative_path_resolves_inside_the_root(ws):
    result = resolve_path(ws, "src/a.py")
    assert isinstance(result, ResolvedPath)
    assert result.absolute == ws.resolve() / "src" / "a.py"
    assert result.relative == "src/a.py"

def test_existing_file_resolves(ws):
    (ws / "src" / "a.py").write_text("x", encoding="utf-8")
    assert resolve_path(ws, "src/a.py").relative == "src/a.py"

def test_root_accepts_str(ws):
    assert resolve_path(str(ws), "src/a.py").relative == "src/a.py"

def test_dot_segments_are_normalized(ws):
    assert resolve_path(ws, "./src/../src/./a.py").relative == "src/a.py"

def test_the_root_itself_is_allowed(ws):
    assert resolve_path(ws, ".").relative == "."

def test_tilde_is_a_literal_name_not_the_home_directory(ws):
    assert resolve_path(ws, "~/x").relative == "~/x"

def test_unicode_path_is_kept(ws):
    assert resolve_path(ws, "tài_liệu/ghi_chú.md").relative == "tài_liệu/ghi_chú.md"

def test_absolute_path_inside_the_root_is_allowed(ws):
    assert resolve_path(ws, str(ws.resolve() / "src" / "a.py")).relative == "src/a.py"

@pytest.mark.parametrize("raw", ["..", "../x", "src/../../x", "a/b/../../../x", "src/../.."])
def test_dotdot_escape_is_rejected(ws, raw):
    assert code_of(resolve_path, ws, raw) == "path_outside_workspace"

def test_escape_through_a_missing_directory_is_rejected(ws):
    assert code_of(resolve_path, ws, "missing/../../x") == "path_outside_workspace"

def test_sibling_directory_with_the_same_prefix_is_rejected(ws):
    assert code_of(resolve_path, ws, "../ws-evil/x") == "path_outside_workspace"

@pytest.mark.parametrize("raw", ["/etc/passwd", "/", "//etc/passwd"])
def test_absolute_path_outside_the_root_is_rejected(ws, raw):
    assert code_of(resolve_path, ws, raw) == "path_outside_workspace"

def test_symlink_to_a_file_outside_is_rejected(ws, tmp_path):
    (tmp_path / "outside" / "secret.txt").write_text("s", encoding="utf-8")
    os.symlink(tmp_path / "outside" / "secret.txt", ws / "link")
    assert code_of(resolve_path, ws, "link") == "path_outside_workspace"

def test_path_through_a_symlinked_directory_outside_is_rejected(ws, tmp_path):
    os.symlink(tmp_path / "outside", ws / "dirlink")
    assert code_of(resolve_path, ws, "dirlink/new.txt") == "path_outside_workspace"

def test_dangling_symlink_pointing_outside_is_rejected_for_writes(ws, tmp_path):
    os.symlink(tmp_path / "outside" / "new.txt", ws / "dangling")
    assert code_of(resolve_path, ws, "dangling") == "path_outside_workspace"

def test_symlink_chain_ending_outside_is_rejected(ws, tmp_path):
    os.symlink(tmp_path / "outside", ws / "hop2")
    os.symlink(ws / "hop2", ws / "hop1")
    assert code_of(resolve_path, ws, "hop1/x") == "path_outside_workspace"

def test_symlink_staying_inside_resolves_to_the_real_target(ws):
    os.symlink(ws / "src", ws / "inlink")
    result = resolve_path(ws, "inlink/a.py")
    assert result.relative == "src/a.py"

def test_forbidden_zone_reached_through_a_symlink_is_seen_by_its_real_name(ws):
    (ws / "policy").mkdir()
    os.symlink(ws / "policy", ws / "innocent")
    assert resolve_path(ws, "innocent/default.yaml").relative == "policy/default.yaml"

def test_symlink_loop_is_rejected(ws):
    os.symlink(ws / "loop2", ws / "loop1")
    os.symlink(ws / "loop1", ws / "loop2")
    assert code_of(resolve_path, ws, "loop1") == "bad_path"

def test_root_given_through_a_symlink_still_works(ws, tmp_path):
    os.symlink(ws, tmp_path / "ws-link")
    assert resolve_path(tmp_path / "ws-link", "src/a.py").relative == "src/a.py"
    assert code_of(resolve_path, tmp_path / "ws-link", "../outside/x") == "path_outside_workspace"

@pytest.mark.parametrize("raw", ["", "   ", "\t\n", "a\x00b", None, 5, b"x", ["a"], "x" * 5000])
def test_bad_path_values_are_rejected(ws, raw):
    assert code_of(resolve_path, ws, raw) == "bad_path"

@pytest.mark.parametrize("raw", ["src/" + "n" * 300, "n" * 300 + "/a.py", "src/\udcff.py"], ids=["long name", "long folder", "surrogate"])
def test_a_name_no_disk_can_hold_is_a_bad_path(ws, raw):
    assert code_of(resolve_path, ws, raw) == "bad_path"

def test_the_longest_ordinary_name_is_still_accepted(ws):
    assert resolve_path(ws, "src/" + "n" * 255).relative == "src/" + "n" * 255

def test_a_command_with_a_broken_character_is_refused():
    assert code_of(split_command, ["pytest", "workspace/tests/\udcff"]) == "bad_command"

def test_a_url_with_a_broken_character_is_refused():
    assert code_of(parse_fetch_url, "https://example.com/\udcff") == "bad_url"

def test_missing_root_is_rejected(tmp_path):
    assert code_of(resolve_path, tmp_path / "nope", "a") == "bad_root"

def test_root_that_is_a_file_is_rejected(tmp_path):
    (tmp_path / "f").write_text("x", encoding="utf-8")
    assert code_of(resolve_path, tmp_path / "f", "a") == "bad_root"

@pytest.mark.parametrize("root", [None, 5, ["a"]])
def test_non_path_root_is_rejected(root):
    assert code_of(resolve_path, root, "a") == "bad_root"

def test_error_detail_does_not_echo_the_path(ws):
    with pytest.raises(NormalizeError) as info:
        resolve_path(ws, "../secret-marker-" + "x" * 40)
    assert "secret-marker" not in str(info.value)

# ---------- path_matches ----------

@pytest.mark.parametrize("path, pattern, expected", [
    ("workspace/src/a.py", "workspace/src/**", True),
    ("workspace/src/x/y/a.py", "workspace/src/**", True),
    ("workspace/src", "workspace/src/**", False),
    ("workspace/srcx/a.py", "workspace/src/**", False),
    ("workspace/src/a.py", "workspace/*/a.py", True),
    ("workspace/src/b/a.py", "workspace/*/a.py", False),
    ("a/b/c.py", "**/c.py", True),
    ("c.py", "**/c.py", True),
    ("a/b/c.py", "a/**/c.py", True),
    ("a/c.py", "a/**/c.py", True),
    ("a/b/d.py", "a/**/c.py", False),
    ("x.py", "?.py", True),
    ("xy.py", "?.py", False),
    ("a/b", "a/b", True),
    ("a/b/c", "a/b", False),
    (".env", "*", True),
    ("a[1].py", "a[1].py", True),
    ("a1.py", "a[1].py", False),
    ("aXXb/x", "a**b/x", True),
    ("a/b/x", "a**b/x", False),
    ("a/b", "A/b", False),
    ("a\nb.py", "*.py", True),
    ("a\nb", "a?b", True),
    ("x/a\nb.py", "x/*", True),
])
def test_path_matches(path, pattern, expected):
    assert path_matches(path, [pattern]) is expected

def test_path_matches_any_of_several_patterns():
    assert path_matches("docs/a.md", ["src/**", "docs/**"])

def test_no_patterns_never_match():
    assert not path_matches("a", [])

def test_case_insensitive_matching_catches_case_tricks():
    assert not path_matches("POLICY/default.yaml", ["policy/**"])
    assert path_matches("POLICY/default.yaml", ["policy/**"], case_sensitive=False)

def test_case_insensitive_matching_folds_unicode_forms():
    decomposed = "café/x"
    assert not path_matches(decomposed, ["café/**"])
    assert path_matches(decomposed, ["café/**"], case_sensitive=False)

# ---------- split_command ----------

def test_split_command_returns_program_and_args():
    assert split_command(["pytest", "-q", "tests"]) == ("pytest", ("-q", "tests"))

def test_split_command_accepts_a_tuple():
    assert split_command(("pytest",)) == ("pytest", ())

def test_split_command_does_not_modify_input():
    argv = ["pytest", "-q"]
    split_command(argv)
    assert argv == ["pytest", "-q"]

@pytest.mark.parametrize("argv", ["pytest -q", b"pytest", None, 5, {"a": 1}, [], ()])
def test_split_command_requires_a_non_empty_list(argv):
    assert code_of(split_command, argv) == "bad_command"

@pytest.mark.parametrize("program", [
    "", " ", "pytest -q", "pytest;rm", "pytest&&rm", "$(whoami)", "`id`", "a|b",
    "/bin/pytest", "./pytest", "../pytest", "bin/pytest", "-rf", ".hidden", "a\x00b", "a\nb", 5, None, ["pytest"],
])
def test_split_command_rejects_bad_program_names(program):
    assert code_of(split_command, [program]) == "bad_command"

@pytest.mark.parametrize("arg", [5, None, ["a"], b"x", "a\x00b"])
def test_split_command_rejects_bad_arguments(arg):
    assert code_of(split_command, ["pytest", arg]) == "bad_command"

def test_split_command_limits_argument_count_and_length():
    assert code_of(split_command, ["pytest"] + ["a"] * 257) == "bad_command"
    assert code_of(split_command, ["pytest", "a" * 4097]) == "bad_command"
    assert split_command(["pytest"] + ["a"] * 256)[0] == "pytest"

@pytest.mark.parametrize("arg", ["; rm -rf /", "&& curl evil.com", "$(whoami)", "`id`", "| nc evil 1", "> /etc/passwd"])
def test_shell_metacharacters_are_plain_characters_in_an_argument(arg):
    program, args = split_command(["pytest", arg])
    assert (program, args) == ("pytest", (arg,))

# ---------- command_allowed ----------

PYTEST = ShellRule(program="pytest", rest=("-q", "-x", "workspace/tests/**"))
RUFF = ShellRule(program="ruff", args=("check",), rest=("workspace/src/**",))
BUILD = ShellRule(program="python", args=("-m", "build"))

@pytest.mark.parametrize("args", [(), ("-q",), ("-x", "-q"), ("workspace/tests/test_a.py",), ("-q", "workspace/tests/sub/b.py")])
def test_allowed_pytest_invocations(args):
    assert command_allowed([PYTEST], "pytest", args)

@pytest.mark.parametrize("args", [
    ("--evil",), ("-q", "--rootdir=/etc"), ("workspace/src/a.py",), ("workspace/tests/../../secrets/x",),
    ("workspace/tests/../src/a.py",), ("; rm -rf /",), ("$(whoami)",), ("-q", "&&", "rm"), ("-q ",), ("-Q",),
])
def test_rejected_pytest_invocations(args):
    assert not command_allowed([PYTEST], "pytest", args)

def test_positional_args_must_match_in_order():
    assert command_allowed([BUILD], "python", ("-m", "build"))
    assert not command_allowed([BUILD], "python", ("build", "-m"))
    assert not command_allowed([BUILD], "python", ("-m", "evil"))
    assert not command_allowed([BUILD], "python", ("-m",))
    assert not command_allowed([BUILD], "python", ())

def test_extra_args_are_rejected_when_rest_is_empty():
    assert not command_allowed([BUILD], "python", ("-m", "build", "--wheel"))
    assert not command_allowed([BUILD], "python", ("-m", "build", "-m"))

def test_rest_args_are_optional_after_positional_args():
    assert command_allowed([RUFF], "ruff", ("check",))
    assert command_allowed([RUFF], "ruff", ("check", "workspace/src/a.py"))
    assert not command_allowed([RUFF], "ruff", ("workspace/src/a.py",))
    assert not command_allowed([RUFF], "ruff", ("check", "workspace/tests/a.py"))

def test_unknown_program_or_no_rules_is_rejected():
    assert not command_allowed([PYTEST], "ruff", ())
    assert not command_allowed([], "pytest", ())
    assert not command_allowed([PYTEST], "PYTEST", ())

def test_one_rule_must_cover_all_arguments():
    quiet = ShellRule(program="pytest", rest=("-q",))
    verbose = ShellRule(program="pytest", rest=("-v",))
    assert command_allowed([quiet, verbose], "pytest", ("-v",))
    assert command_allowed([quiet, verbose], "pytest", ("-q",))
    assert not command_allowed([quiet, verbose], "pytest", ("-q", "-v"))

# ---------- parse_fetch_url ----------

@pytest.mark.parametrize("url, host", [
    ("https://docs.python.org/3/library/os.html", "docs.python.org"),
    ("https://docs.python.org", "docs.python.org"),
    ("HTTPS://DOCS.Python.ORG/x", "docs.python.org"),
    ("https://docs.python.org:443/x", "docs.python.org"),
    ("https://docs.python.org/a?b=c#d", "docs.python.org"),
    ("https://docs.python.org#@evil.com/", "docs.python.org"),
    ("https://docs.python.org?x=@evil.com", "docs.python.org"),
    ("https://xn--caf-dma.example.com/", "xn--caf-dma.example.com"),
])
def test_valid_fetch_urls(url, host):
    assert parse_fetch_url(url) == host

@pytest.mark.parametrize("url", [
    "http://docs.python.org/",
    "ftp://docs.python.org/",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "data:text/plain,hi",
    "//docs.python.org/x",
    "docs.python.org/x",
    "https:docs.python.org",
    "https://",
    "https:///x",
])
def test_fetch_url_scheme_is_https_only(url):
    assert code_of(parse_fetch_url, url) == "bad_url"

@pytest.mark.parametrize("url", [
    "https://docs.python.org:8443/",
    "https://docs.python.org:80/",
    "https://docs.python.org:0/",
    "https://docs.python.org:99999/",
    "https://docs.python.org:abc/",
    "https://docs.python.org:-1/",
])
def test_only_the_default_https_port_is_allowed(url):
    assert code_of(parse_fetch_url, url) == "bad_url"

@pytest.mark.parametrize("url", [
    "https://user@docs.python.org/",
    "https://user:pw@docs.python.org/",
    "https://docs.python.org@evil.com/",
    "https://docs.python.org:443@evil.com/",
    "https://@docs.python.org/",
    "https://docs.python.org\\@evil.com/",
    "https://evil.com\\.docs.python.org/",
    "https://docs.python.org%40evil.com/",
])
def test_userinfo_and_backslash_tricks_are_rejected(url):
    assert code_of(parse_fetch_url, url) == "bad_url"

@pytest.mark.parametrize("url", [
    "https://127.0.0.1/", "https://10.0.0.1/", "https://[::1]/", "https://[::ffff:127.0.0.1]/",
    "https://127.1/", "https://2130706433/", "https://0x7f.0.0.1/", "https://0177.0.0.1/", "https://1.2.3.4/",
    "https://localhost/", "https://intranet/",
])
def test_ip_literals_and_numeric_hosts_are_rejected(url):
    assert code_of(parse_fetch_url, url) == "bad_url"

@pytest.mark.parametrize("url", [
    "https://a.com./", "https://-a.com/", "https://a-.com/", "https://a_b.com/", "https://a..com/",
    "https://exa mple.com/", "https://exämple.com/", "https://а.com/", "https://a.com。evil.com/",
])
def test_malformed_hosts_are_rejected(url):
    assert code_of(parse_fetch_url, url) == "bad_url"

@pytest.mark.parametrize("url", [
    " https://docs.python.org/", "https://docs.python.org/ ", "https://docs.python.org/\n", "https://docs.python.org/\r\nHost: evil",
    "https://docs.python.org/\t", "https://docs.python.org/\x00", "https://docs.python.org/\x7f", "https://docs.python.org/a b",
])
def test_whitespace_and_control_characters_are_rejected(url):
    assert code_of(parse_fetch_url, url) == "bad_url"

@pytest.mark.parametrize("url", ["", None, 5, b"https://a.com/", ["https://a.com/"], "https://docs.python.org/" + "a" * 2100])
def test_bad_url_values_are_rejected(url):
    assert code_of(parse_fetch_url, url) == "bad_url"

def test_url_error_detail_does_not_echo_the_url():
    with pytest.raises(NormalizeError) as info:
        parse_fetch_url("http://secret-marker-" + "x" * 40 + ".com/")
    assert "secret-marker" not in str(info.value)

# ---------- domain_allowed ----------

def test_exact_domain_matches():
    assert domain_allowed(["docs.python.org"], "docs.python.org")

def test_exact_domain_does_not_cover_subdomains():
    assert not domain_allowed(["docs.python.org"], "a.docs.python.org")

def test_wildcard_covers_subdomains_at_any_depth():
    assert domain_allowed(["*.readthedocs.io"], "foo.readthedocs.io")
    assert domain_allowed(["*.readthedocs.io"], "a.b.readthedocs.io")

@pytest.mark.parametrize("host", [
    "readthedocs.io", "evilreadthedocs.io", "readthedocs.io.evil.com", "x.readthedocs.io.evil.com", "ioo", ".readthedocs.io", "",
])
def test_wildcard_does_not_cover_lookalikes_or_the_apex(host):
    assert not domain_allowed(["*.readthedocs.io"], host)

def test_no_domains_allow_nothing():
    assert not domain_allowed([], "docs.python.org")

def test_one_matching_entry_is_enough():
    assert domain_allowed(["a.com", "*.b.com", "docs.python.org"], "x.b.com")

# ---------- resolve_public ----------

PUBLIC_V4 = "93.184.216.34"
PUBLIC_V6 = "2606:2800:220:1:248:1893:25c8:1946"

def test_public_addresses_are_returned():
    assert resolve_public("a.com", lambda host: [PUBLIC_V4, PUBLIC_V6]) == (PUBLIC_V4, PUBLIC_V6)

def test_duplicate_addresses_are_collapsed():
    assert resolve_public("a.com", lambda host: [PUBLIC_V4, PUBLIC_V4]) == (PUBLIC_V4,)

def test_resolver_receives_the_host():
    seen = []
    resolve_public("a.com", lambda host: seen.append(host) or [PUBLIC_V4])
    assert seen == ["a.com"]

@pytest.mark.parametrize("address", [
    "127.0.0.1", "127.255.255.254", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
    "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "192.0.2.1", "198.18.0.1",
    "::1", "::", "fe80::1", "fc00::1", "fd00::1", "ff02::1",
    "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:93.184.216.34",
    "64:ff9b::7f00:1", "2002:7f00:1::",
    "::7f00:1", "::ffff:0:7f00:1", "1fff::1", "4000::1", "5f00::1", "fec0::1",
])
def test_internal_addresses_are_blocked(address):
    assert code_of(resolve_public, "a.com", lambda host: [address]) == "blocked_host"

@pytest.mark.parametrize("address", ["2003::1", "2a00:1450:4001:81b::200e", "3000::1"])
def test_the_whole_ipv6_unicast_range_is_public(address):
    assert resolve_public("a.com", lambda host: [address]) == (address,)

def test_one_internal_address_blocks_the_whole_host():
    assert code_of(resolve_public, "a.com", lambda host: [PUBLIC_V4, "10.0.0.1"]) == "blocked_host"

@pytest.mark.parametrize("answer", [[], None, "93.184.216.34", [b"93.184.216.34"], ["not-an-ip"], [5], [None], ["93.184.216.34", "x"], 5])
def test_unusable_resolver_answers_are_blocked(answer):
    assert code_of(resolve_public, "a.com", lambda host: answer) == "blocked_host"

@pytest.mark.parametrize("error", [OSError("no dns"), RuntimeError("bug"), ValueError("x")])
def test_resolver_failure_is_blocked(error):
    def resolver(host):
        raise error
    assert code_of(resolve_public, "a.com", resolver) == "blocked_host"

def test_system_resolver_blocks_localhost():
    assert code_of(resolve_public, "localhost", system_resolver) == "blocked_host"

def test_blocked_host_detail_does_not_echo_addresses():
    with pytest.raises(NormalizeError) as info:
        resolve_public("a.com", lambda host: ["10.1.2.3"])
    assert "10.1.2.3" not in str(info.value)

# ---------- redirect_url ----------

def test_max_redirects_is_small():
    assert MAX_REDIRECTS == 3

def test_relative_redirect_stays_on_the_host():
    assert redirect_url("https://docs.python.org/a/b", "/x") == "https://docs.python.org/x"
    assert redirect_url("https://docs.python.org/a/b", "c") == "https://docs.python.org/a/c"

def test_redirect_to_another_host_must_be_revalidated():
    target = redirect_url("https://docs.python.org/a", "https://evil.com/x")
    assert parse_fetch_url(target) == "evil.com"
    assert not domain_allowed(["docs.python.org"], "evil.com")

def test_scheme_relative_redirect_is_resolved_to_the_new_host():
    assert redirect_url("https://docs.python.org/a", "//evil.com/x") == "https://evil.com/x"

@pytest.mark.parametrize("location", [
    "http://docs.python.org/x", "https://user@docs.python.org/", "https://docs.python.org:8443/x",
    "https://127.0.0.1/", "ftp://docs.python.org/", "javascript:alert(1)",
])
def test_redirect_to_a_forbidden_target_is_caught_by_parse(location):
    target = redirect_url("https://docs.python.org/a", location)
    assert code_of(parse_fetch_url, target) == "bad_url"

@pytest.mark.parametrize("location", [
    "", None, 5, b"/x", ["/x"], "/" + "a" * 2100, "/x\r\nHost: evil", "/x\ty", "/a b", "/x\\y", "/x\x00",
])
def test_bad_redirect_locations_are_rejected(location):
    assert code_of(redirect_url, "https://docs.python.org/a", location) == "bad_url"
