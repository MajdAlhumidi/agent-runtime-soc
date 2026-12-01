"""Offline tests of the publishing boundary; never invoke Git or an auth provider."""

from pathlib import Path
from subprocess import CompletedProcess

import pytest

from scripts.publish import PublishError, Publisher


OWNER = "MajdAlhumidi"
ORIGIN = f"https://github.com/{OWNER}/agent-runtime-soc.git"
HEAD = "1" * 40
OLD_HEAD = "2" * 40


class FakeGit:
    def __init__(self, root: Path):
        self.root = root
        self.calls = []
        self.origin = self.push_origin = ORIGIN
        self.branch = "main"
        self.dirty = False
        self.configured_store = "wincredman"
        # None means this session cannot access the protected store.
        self.stores = {"wincredman": None, "dpapi": None}
        self.remote_sha = OLD_HEAD
        self.remote_after_push = HEAD
        self.push_rc = 0

    def __call__(self, args, *, env, capture=True):
        argv = tuple(map(str, args))
        # Only retain security-related non-secret settings for assertions.
        settings = {
            key: env.get(key)
            for key in (
                "GCM_CREDENTIAL_STORE",
                "GCM_INTERACTIVE",
                "GIT_TERMINAL_PROMPT",
                "GIT_SSL_NO_VERIFY",
            )
        }
        self.calls.append((argv, settings, capture))

        def done(stdout="", rc=0):
            return CompletedProcess(list(argv), rc, stdout, "")

        if "rev-parse" in argv:
            if "--show-toplevel" in argv:
                return done(str(self.root))
            if "--absolute-git-dir" in argv or "--git-dir" in argv:
                return done(str(self.root / ".git"))
            if "HEAD" in argv:
                return done(HEAD)
        if "remote" in argv and "get-url" in argv:
            return done(self.push_origin if "--push" in argv else self.origin)
        if "branch" in argv and "--show-current" in argv:
            return done(self.branch)
        if "status" in argv:
            return done(" M README.md\n" if self.dirty else "")
        if "config" in argv:
            if "--get" in argv:
                if "credential.credentialStore" in argv:
                    return done(self.configured_store)
                return done(rc=1)
            return done()
        if "credential-manager" in argv:
            if "--version" in argv:
                return done("fixture credential manager")
            if "github" in argv and "list" in argv:
                accounts = self.stores[env["GCM_CREDENTIAL_STORE"]]
                return done(accounts or "", rc=255 if accounts is None else 0)
            if "github" in argv and "login" in argv:
                self.stores[env["GCM_CREDENTIAL_STORE"]] = OWNER
                return done()
        if "ls-remote" in argv:
            assert "refs/heads/main" in argv
            return done(f"{self.remote_sha}\trefs/heads/main\n")
        if "push" in argv:
            assert "origin" in argv and "main" in argv
            assert "--no-follow-tags" in argv
            assert not any(arg.startswith("--force") or arg == "-f" for arg in argv)
            if not self.push_rc:
                self.remote_sha = self.remote_after_push
            return done(rc=self.push_rc)
        raise AssertionError(f"Unsupported fixture command: {argv}")

    def command_calls(self, command):
        return [call for call in self.calls if command in call[0]]

    def local_config_writes(self):
        return [call for call in self.command_calls("config") if "--get" not in call[0]]


@pytest.fixture
def publishing(tmp_path):
    root = tmp_path / "agent-runtime-soc"
    (root / ".git").mkdir(parents=True)
    git = FakeGit(root)
    return Publisher(root, git), git


@pytest.mark.parametrize("bad_remote", ["origin", "push_origin"])
def test_unexpected_repository_destination_blocks_all_writes(publishing, bad_remote):
    publisher, git = publishing
    setattr(git, bad_remote, "https://github.com/example/other.git")
    with pytest.raises(PublishError):
        publisher.execute(connect=True)
    assert not git.command_calls("push")
    assert not git.command_calls("login")
    assert not git.command_calls("ls-remote")
    assert not git.local_config_writes()


@pytest.mark.parametrize("connect", [False, True])
def test_unavailable_protected_stores_block_publish_and_login(publishing, connect):
    publisher, git = publishing
    with pytest.raises(PublishError):
        publisher.execute(connect=connect)
    assert git.command_calls("list")
    assert not git.command_calls("push")
    assert not git.command_calls("login")
    assert not git.local_config_writes()


def test_read_only_comparison_does_not_establish_write_authorization(publishing):
    publisher, git = publishing
    assert publisher.execute(verify_only=True) == 0
    (argv, env, _capture), = git.command_calls("ls-remote")
    assert "credential.helper=" in argv
    assert "credential.helper=manager" not in argv
    assert "http.sslVerify=true" in argv
    assert "http.https://github.com.sslVerify=true" in argv
    assert not env["GIT_SSL_NO_VERIFY"]
    assert not git.command_calls("push")
    assert not git.command_calls("login")
    assert not git.local_config_writes()


def test_explicit_sign_in_publishes_and_verifies_before_saving_configuration(publishing):
    publisher, git = publishing
    # Available but empty protected store, followed by fixture-only browser login.
    git.stores["wincredman"] = ""
    assert publisher.execute(connect=True, store="wincredman") == 0
    (login_argv, login_env, _capture), = git.command_calls("login")
    assert "--browser" in login_argv
    assert "--username" in login_argv and OWNER in login_argv
    assert login_env["GCM_CREDENTIAL_STORE"] == "wincredman"
    (push_call,) = git.command_calls("push")
    push_argv, push_env, _capture = push_call
    assert "credential.helper=" in push_argv
    assert "credential.helper=manager" in push_argv
    assert "http.sslVerify=true" in push_argv
    assert "http.https://github.com.sslVerify=true" in push_argv
    assert push_env["GCM_CREDENTIAL_STORE"] == "wincredman"
    assert push_env["GIT_TERMINAL_PROMPT"] == "0"
    read_call = git.command_calls("ls-remote")[-1]
    writes = git.local_config_writes()
    assert writes
    assert git.calls.index(push_call) < git.calls.index(read_call) < git.calls.index(writes[0])


def test_remote_sha_mismatch_is_not_a_successful_publish(publishing):
    publisher, git = publishing
    git.stores["wincredman"] = OWNER
    git.remote_after_push = OLD_HEAD
    with pytest.raises(PublishError):
        publisher.execute()
    assert len(git.command_calls("push")) == 1
    assert git.command_calls("ls-remote")
    assert not git.local_config_writes()


def test_failed_write_does_not_save_unverified_configuration(publishing):
    publisher, git = publishing
    git.stores["wincredman"] = OWNER
    git.push_rc = 1
    with pytest.raises(PublishError):
        publisher.execute()
    assert len(git.command_calls("push")) == 1
    assert not git.local_config_writes()


@pytest.mark.parametrize("case", ["dirty", "non_main"])
def test_local_repository_state_is_checked_before_login(publishing, case):
    publisher, git = publishing
    if case == "dirty":
        git.dirty = True
    else:
        git.branch = "feature/example"
    git.stores["wincredman"] = ""
    with pytest.raises(PublishError):
        publisher.execute(connect=True)
    assert not git.command_calls("push")
    assert not git.command_calls("login")
    assert not git.local_config_writes()
