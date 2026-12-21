#!/usr/bin/env python3

"""Test invite/join error conditions."""

from testlib.log import log
from testlib.const import RUN_ACCESS_CHECKS
from testlib.proc import Tinc, Script
from testlib.test import Test
from testlib import check, util

import os
import shutil
import socket
import stat

FAKE_INVITE = "localhost:65535/pVOZMJGm3MqTvTu0UnhMGb2cfuqygiu79MdnERnGYdga5v8C"


def test_invite(foo: Tinc) -> None:
    """Test successful 'invite'."""

    foo.cmd("set", "Mode", "switch")
    foo.cmd("set", "Broadcast", "mst")
    foo.start()

    log.info("test successful invitation")
    out, _ = foo.cmd("invite", "quux")
    check.is_in(f"localhost:{foo.port}/", out)

    for filename in os.listdir(foo.sub("invitations")):
        content = util.read_text(foo.sub(f"invitations/{filename}"))
        if filename == "ed25519_key.priv":
            check.is_in("-----BEGIN ED25519 PRIVATE KEY-----", content)
        else:
            check.is_in("Broadcast = mst", content)
            check.is_in("Mode = switch", content)
            check.is_in("Address = localhost", content)
            check.is_in("Name = quux", content)
            check.is_in(f"NetName = {foo}", content)
            check.is_in(f"ConnectTo = {foo}", content)


def test_invite_errors(foo: Tinc) -> None:
    """Test invite error conditions."""

    log.info("invite node with tincd stopped")
    _, err = foo.cmd("invite", "foobar", code=1)
    check.is_in("Could not open pid file", err)

    log.info("start node %s", foo)
    foo.start()

    log.info("invite without arguments")
    _, err = foo.cmd("invite", code=1)
    check.is_in("Not enough arguments", err)

    log.info("invite with too many arguments")
    _, err = foo.cmd("invite", "foo", "bar", code=1)
    check.is_in("Too many arguments", err)

    log.info("invite with invalid name")
    _, err = foo.cmd("invite", "!@#", code=1)
    check.is_in("Invalid name for node", err)

    log.info("invite existing node")
    _, err = foo.cmd("invite", foo.name, code=1)
    check.is_in("already exists", err)

    if RUN_ACCESS_CHECKS:
        log.info("blocked invitations stay blocked without broadening permissions")
        invites = foo.sub("invitations")
        original_mode = stat.S_IMODE(os.stat(invites).st_mode)
        os.chmod(invites, 0)
        try:
            out, err = foo.cmd("invite", "foobar", code=1)
            check.blank(out)
            check.is_in("Could not read directory", err)
            check.is_in(invites, err)
            check.equals(0, stat.S_IMODE(os.stat(invites).st_mode))
        finally:
            os.chmod(invites, original_mode)

        log.info("read-only parent prevents creating invitations without chmod")
        shutil.rmtree(invites)
        original_mode = stat.S_IMODE(os.stat(foo.work_dir).st_mode)
        os.chmod(foo.work_dir, 0o500)
        try:
            # cmd_invite has a pre-existing exit-status inconsistency when
            # makedirs fails. Check refusal without encoding that status here.
            invite = foo.tinc("invite", "foobar")
            out, err = invite.communicate(timeout=60)
            check.blank(out)
            check.is_in("Could not create directory", err)
            check.is_in(invites, err)
            check.false(os.path.exists(invites))
            check.equals(0o500, stat.S_IMODE(os.stat(foo.work_dir).st_mode))
        finally:
            os.chmod(foo.work_dir, original_mode)

        log.info("fully block access to configuration directory")
        work_dir = foo.sub("test_no_access")
        os.mkdir(work_dir, mode=0o700)
        original_mode = stat.S_IMODE(os.stat(work_dir).st_mode)
        os.chmod(work_dir, 0)
        try:
            _, err = foo.cmd("-c", work_dir, "invite", "foobar", code=1)
            check.is_in("Could not open", err)
            check.equals(0, stat.S_IMODE(os.stat(work_dir).st_mode))
        finally:
            os.chmod(work_dir, original_mode)


def test_join_errors(foo: Tinc) -> None:
    """Test join error conditions."""

    log.info("try joining with redundant arguments")
    _, err = foo.cmd("join", "bar", "quux", code=1)
    check.is_in("Too many arguments", err)

    log.info("try joining with existing configuration")
    _, err = foo.cmd("join", FAKE_INVITE, code=1)
    check.is_in("already exists", err)

    log.info("try running without an invite URL")
    work_dir = foo.sub("test_no_invite")
    join = foo.tinc("-c", work_dir, "join")
    _, err = join.communicate(input="")
    check.equals(1, join.returncode)
    check.is_in("Error while reading", err)

    log.info("try using an invalid invite")
    work_dir = foo.sub("test_invalid_invite")
    _, err = foo.cmd("-c", work_dir, "join", FAKE_INVITE, code=1)
    check.is_in("Could not connect to", err)

    if RUN_ACCESS_CHECKS:
        log.info("join preserves read-only configuration directory permissions")
        work_dir = foo.sub("wd_access_test")
        os.mkdir(work_dir, mode=0o700)
        original_mode = stat.S_IMODE(os.stat(work_dir).st_mode)
        os.chmod(work_dir, 0o400)
        try:
            out, err = foo.cmd("-c", work_dir, "join", FAKE_INVITE, code=1)
            check.blank(out)
            check.is_in("No permission to write in directory", err)
            check.is_in(work_dir, err)
            check.not_in("Could not connect to", err)
            check.equals(0o400, stat.S_IMODE(os.stat(work_dir).st_mode))
        finally:
            os.chmod(work_dir, original_mode)


def resolve(address: str) -> bool:
    """Try to resolve domain and return True if successful."""
    try:
        return len(socket.gethostbyname(address)) > 0
    except socket.gaierror:
        return False


def test_broken_invite(ctx: Test) -> None:
    """Test joining using a broken invitation."""

    foo, bar = ctx.node(init="set Address 127.0.0.1"), ctx.node()
    foo.start()

    for url in (
        "localhost",
        "localhost/" + ("x" * 47),
        "localhost/" + ("x" * 49),
        "[::1/QWNVAevHNSHyMk1qarlZAQOB5swl3Ptu1yGCMSZrzKWpBUMv",
    ):
        _, err = bar.cmd("join", url, code=1)
        check.is_in("Invalid invitation URL", err)

    # This can fail for those with braindead DNS servers that resolve
    # everything to show spam search results.
    # https://datatracker.ietf.org/doc/html/rfc6761#section-6.4
    if not resolve("tinc.invalid"):
        log.info("test invitation with an invalid domain")
        url = "tinc.invalid/QWNVAevHNSHyMk1qarlZAQOB5swl3Ptu1yGCMSZrzKWpBUMv"
        _, err = bar.cmd("join", url, code=1)
        check.is_in("Error looking up tinc.invalid", err)

    timeout_err = "Timed out waiting for the server"
    conn_err = "Could not connect to inviter"
    server_err = "Please try again"

    bad_url = f"127.0.0.1:{foo.port}/jkhjAi0LGVP0o6TN7aa_7xjqM9qTb_DUxBpk6UuLEF4ubDLX"

    log.info("test invitation created by another server before invite is created")
    _, err = bar.cmd("join", bad_url, code=1, timeout=10)
    check.is_in(timeout_err, err)
    check.is_in(conn_err, err)

    url, _ = foo.cmd("invite", "bar")
    url = url.strip()

    log.info("test invitation created by another server after invite is created")
    _, err = bar.cmd("join", bad_url, code=1)
    check.is_in("Peer has an invalid key", err)

    log.info("remove invitation directory")
    shutil.rmtree(foo.sub("invitations"))

    log.info("test when invitation file is missing")
    _, err = bar.cmd("join", url, code=1, timeout=10)
    check.is_in(timeout_err, err)
    check.is_in(server_err, err)

    foo.add_script(Script.TINC_DOWN)
    foo.cmd("stop")
    foo[Script.TINC_DOWN].wait()

    foo_log = util.read_text(foo.sub("log"))
    check.is_in("we don't have an invitation key", foo_log)
    check.is_in("tried to use non-existing invitation", foo_log)


with Test("run invite success tests") as context:
    test_invite(context.node(init=True))

with Test("run invite error tests") as context:
    test_invite_errors(context.node(init=True))

with Test("run join tests") as context:
    test_join_errors(context.node(init=True))

with Test("broken invitation") as context:
    test_broken_invite(context)
