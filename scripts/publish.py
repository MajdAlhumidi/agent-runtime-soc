"""Publish reviewed commits using ordinary Git and the official credential manager.

No PowerShell execution-policy changes, raw credential access, force push, or
automatic staging. Only the established repository and main branch are allowed.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys


OWNER = "MajdAlhumidi"
ORIGIN = f"https://github.com/{OWNER}/agent-runtime-soc.git"
STORES = ("wincredman", "dpapi")
SHA_RE = re.compile(r"[0-9a-f]{40}")


class PublishError(RuntimeError):
    pass


class Publisher:
    def __init__(self, root: Path, run=None):
        self.root = root.resolve()
        self.run = run or self._native_git
        self.dpapi_path = self.root / ".git" / "gcm-dpapi"

    def _native_git(self, args, *, env, capture=True):
        return subprocess.run(
            ["git", *args], cwd=self.root, env=env, text=True,
            encoding="utf-8", errors="replace", capture_output=capture,
            check=False,
        )

    def _env(self, store="", interactive=False):
        env = os.environ.copy()
        # Do not inherit diagnostic tracing or an override disabling TLS.
        for key in list(env):
            if key.startswith(("GIT_TRACE", "GCM_TRACE")) or key in {
                "GIT_SSL_NO_VERIFY", "GIT_CURL_VERBOSE", "GIT_ASKPASS",
                "SSH_ASKPASS", "GCM_CREDENTIAL_STORE", "GCM_DPAPI_STORE_PATH",
            }:
                env.pop(key, None)
        env.update(POWERSHELL_TELEMETRY_OPTOUT="1", DOTNET_CLI_TELEMETRY_OPTOUT="1",
                   GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="Always" if interactive else "Never")
        if store:
            env["GCM_CREDENTIAL_STORE"] = store
        if store == "dpapi":
            env["GCM_DPAPI_STORE_PATH"] = str(self.dpapi_path)
        return env

    def _git(self, args, *, store="", interactive=False, capture=True, protected=False):
        options = []
        if protected:
            options = ["-c", "credential.helper=", "-c", "http.sslVerify=true",
                       "-c", "http.https://github.com.sslVerify=true",
                       "-c", f"credential.https://github.com.username={OWNER}",
                       "-c", f"credential.interactive={'Always' if interactive else 'Never'}"]
            if store:
                options += ["-c", "credential.helper=manager", "-c", f"credential.credentialStore={store}"]
            if store == "dpapi":
                options += ["-c", f"credential.dpapiStorePath={self.dpapi_path}"]
        return self.run(options + list(args), env=self._env(store, interactive), capture=capture)

    def _read(self, *args, optional=False):
        result = self._git(args)
        if result.returncode:
            if optional and result.returncode == 1:
                return ""
            raise PublishError(f"Git configuration/check failed: {args[0]}.")
        return (result.stdout or "").strip()

    def _validate(self):
        if Path(self._read("rev-parse", "--show-toplevel")).resolve() != self.root:
            raise PublishError("Unexpected Git repository root.")
        if Path(self._read("rev-parse", "--absolute-git-dir")).resolve() != self.root / ".git":
            raise PublishError("Unexpected local Git metadata directory.")
        for args in [("remote", "get-url", "--all", "origin"),
                     ("remote", "get-url", "--push", "--all", "origin")]:
            if self._read(*args) != ORIGIN:
                raise PublishError("Origin must be the expected Agent Runtime SOC GitHub repository.")
        if self._read("branch", "--show-current") != "main":
            raise PublishError("Switch to the main branch before publishing.")
        head = self._read("rev-parse", "HEAD")
        if not SHA_RE.fullmatch(head):
            raise PublishError("Unable to resolve the local main commit.")
        version = self._read("credential-manager", "--version")
        configured = self._read("config", "--local", "--get", "credential.credentialStore", optional=True)
        old = self._read("config", "--local", "--get", "credential.dpapiStorePath", optional=True)
        legacy = self.root / "data" / "git-credentials"
        if old and legacy.exists() and Path(old).resolve() == legacy and legacy.resolve() == legacy:
            ignored = self._git(["check-ignore", "-q", "--", "data/git-credentials"])
            tracked = self._read("ls-files", "--", "data/git-credentials")
            if ignored.returncode == 0 and not tracked:
                self.dpapi_path = legacy
        if self.dpapi_path.resolve() != self.dpapi_path:
            raise PublishError("Protected credential-store path must not redirect outside its expected location.")
        print(f"Git Credential Manager: {version}")
        return head, configured

    def _remote(self, store=""):
        result = self._git(["ls-remote", "--exit-code", "origin", "refs/heads/main"],
                           store=store, protected=True)
        if result.returncode == 0:
            for line in (result.stdout or "").splitlines():
                match = re.fullmatch(r"([0-9a-f]{40})\s+refs/heads/main", line)
                if match:
                    return match[1]
        return None

    def _store_status(self, store):
        # Account names only. Never run `git credential fill` or read vault files.
        result = self._git(["credential-manager", "github", "list"], store=store, protected=True)
        if result.returncode:
            return "Unavailable"
        pattern = rf"(?<![a-z0-9-]){re.escape(OWNER)}(?![a-z0-9-])"
        return "AccountPresent" if re.search(pattern, result.stdout or "", re.IGNORECASE) else "Accessible"

    @staticmethod
    def _report(head, remote):
        print(f"Local main : {head}\nRemote main: {remote}\nMatch: {head == remote}")

    def execute(self, connect=False, verify_only=False, check=False, store="Auto"):
        if store not in ("Auto", *STORES) or sum(map(bool, (connect, verify_only, check))) > 1:
            raise PublishError("Choose one operation and a supported protected credential store.")
        head, configured = self._validate()
        if check:
            # Avoid printing unexpected configuration values.
            print(f"Repository: {ORIGIN}\nLocal main: {head}")
            print(f"Configured protected store: {configured if configured in STORES else 'not selected'}")
            print("Only Windows Credential Manager or DPAPI will be used. TLS verification stays enabled.")
            return 0
        candidates = [store] if store != "Auto" else list(dict.fromkeys(s for s in (configured, *STORES) if s in STORES))
        if verify_only:
            remote = self._remote()
            if not remote:
                for candidate in candidates:
                    if self._store_status(candidate) == "AccountPresent":
                        remote = self._remote(candidate)
                        if remote:
                            break
            if not remote:
                raise PublishError("Unable to read the expected remote main branch.")
            print("Remote read succeeded. This does not establish write authorization.")
            self._report(head, remote)
            return 0
        if self._read("status", "--porcelain"):
            raise PublishError("Commit and review intended changes first. This tool never stages files.")
        selected = accessible = None
        for candidate in candidates:
            status = self._store_status(candidate)
            if status != "Unavailable" and accessible is None:
                accessible = candidate
            if status == "AccountPresent":
                selected = candidate
                break
        if not accessible:
            raise PublishError("No protected credential store is accessible. Use the normal interactive Windows user session; no push was attempted.")
        if connect:
            selected = selected or accessible
            print("Complete official GitHub browser sign-in. Never paste a token into this tool or chat.", flush=True)
            result = self._git(["credential-manager", "github", "login", "--browser", "--username", OWNER, "--force"],
                               store=selected, interactive=True, capture=False, protected=True)
            if result.returncode or self._store_status(selected) != "AccountPresent":
                raise PublishError("GitHub sign-in or protected credential storage failed.")
        if not selected:
            raise PublishError("No saved account for this repository owner. Run scripts\\publish.cmd -Connect in your normal Windows session.")
        print(f"Found the expected account in {selected}. Write authorization will be verified by the push.", flush=True)
        result = self._git(["push", "--no-follow-tags", "origin", "main"], store=selected, capture=False, protected=True)
        if result.returncode:
            raise PublishError("Push failed. Local commits are preserved; no force-push was attempted.")
        remote = self._remote(selected)
        if remote != head:
            raise PublishError("Remote main does not match the local commit; verification is incomplete.")
        settings = {"credential.credentialStore": selected,
                    "credential.https://github.com.username": OWNER,
                    "http.sslVerify": "true", "http.https://github.com.sslVerify": "true"}
        if selected == "dpapi":
            settings["credential.dpapiStorePath"] = str(self.dpapi_path)
        for key, value in settings.items():
            if self._git(["config", "--local", key, value]).returncode:
                raise PublishError("Remote SHA matches, but local non-secret settings could not be saved.")
        print(f"Published and verified GitHub main using {selected}.")
        self._report(head, remote)
        return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("-Connect", "--connect", action="store_true")
    mode.add_argument("-VerifyOnly", "--verify-only", action="store_true")
    mode.add_argument("-Check", "--check", action="store_true")
    parser.add_argument("-Store", "--store", choices=("Auto", *STORES), default="Auto")
    args = parser.parse_args()
    try:
        return Publisher(Path(__file__).resolve().parent.parent).execute(**vars(args))
    except (PublishError, OSError) as exc:
        # Do not include command arguments or untrusted process output in errors.
        print(f"Publish error: {exc if isinstance(exc, PublishError) else 'Git could not be started.'}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
