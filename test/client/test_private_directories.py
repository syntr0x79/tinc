#!/usr/bin/env python3
"""A supervised native daemon must keep the application's directories private."""
import argparse
import array
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
import threading
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--tinc', required=True)
    parser.add_argument('--tincd', required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='tinc-private-', dir='/tmp') as temporary:
        directory = Path(temporary)
        hosts = directory / 'hosts'
        hosts.mkdir(mode=0o700)
        address = str(directory / 'guard')
        failures = []
        broker = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        broker.bind(address)
        broker.listen()
        broker.settimeout(0.1)
        closing = threading.Event()

        def prepare():
            while not closing.is_set():
                try:
                    connection, _ = broker.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                with connection:
                    descriptors = []
                    try:
                        connection.settimeout(2)
                        data, controls, flags, _ = connection.recvmsg(1, socket.CMSG_SPACE(4))
                        for level, kind, payload in controls:
                            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                                received = array.array('i')
                                received.frombytes(payload)
                                descriptors.extend(received)
                        if data != b'\x01' or flags or len(descriptors) != 1:
                            raise RuntimeError('invalid socket-guard request')
                        connection.sendall(b'\x00')
                    except Exception as error:
                        failures.append(error)
                    finally:
                        for descriptor in descriptors:
                            os.close(descriptor)

        worker = threading.Thread(target=prepare, daemon=True)
        worker.start()
        env = dict(os.environ, TINC_SOCKET_GUARD=address)

        def control(*command):
            return subprocess.run([args.tinc, '-b', '-c', str(directory), *command],
                                  env=env, check=True, capture_output=True, timeout=5)

        def private():
            for path in (directory, hosts):
                actual = stat.S_IMODE(path.stat().st_mode)
                if actual != 0o700:
                    raise AssertionError(f'{path.name} permissions widened to {actual:o}')

        try:
            private()
            control('init', 'privateclient')
            private()
            for attempt in range(2):
                app, device = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
                config = ('Name = privateclient\nMode = router\nAddressFamily = ipv4\n'
                          f'DeviceType = fd\nDevice = {device.fileno()}\nPort = 0\n'
                          'AutoConnect = no\nBroadcast = no\nLocalDiscovery = no\n'
                          'TCPOnly = yes\nSandbox = off\n')
                (directory / 'tinc.conf').write_text(config)
                logpath = directory / f'daemon-{attempt}.log'
                with logpath.open('w') as log:
                    daemon = subprocess.Popen([args.tincd, '-D', '-c', str(directory), '-d2',
                                               '--pidfile=' + str(directory / 'pid')],
                                              pass_fds=(device.fileno(),), env=env,
                                              stdout=log, stderr=log)
                    try:
                        deadline = time.monotonic() + 5
                        while 'Ready' not in logpath.read_text():
                            if daemon.poll() is not None or time.monotonic() >= deadline:
                                raise AssertionError('daemon failed startup: ' + logpath.read_text())
                            time.sleep(0.02)
                        private()
                        control('dump', 'nodes')
                        private()
                        control('reload')
                        private()
                        control('stop')
                        daemon.wait(timeout=5)
                        private()
                    finally:
                        if daemon.poll() is None:
                            daemon.kill()
                            daemon.wait(timeout=5)
                        app.close()
                        device.close()
            if failures:
                raise failures[0]
        finally:
            closing.set()
            broker.close()
            worker.join(timeout=2)
        print('private directories retained through init, startup, control and restart')


if __name__ == '__main__':
    main()
