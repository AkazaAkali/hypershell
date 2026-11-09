"""Real native CLI and installed SDK tests; run on a native arm64 Mac, not emulation."""
import errno
import fcntl
import json
import os
from pathlib import Path
import socket
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
PYTHON = str(Path(sys.executable).resolve())
RUNTIME = ROOT / 'target/aarch64-apple-darwin/release/hypershell'

@unittest.skipUnless(sys.platform == 'darwin', 'requires real macOS Seatbelt')
class SeatbeltTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='hypershell-test-')
        self.root = Path(self.directory.name).resolve()
        self.run_count = 0
    def tearDown(self):
        self.directory.cleanup()
    def run_cli(self, argv, *, profile=None, limit=10):
        self.run_count += 1
        scratch = self.root / ('scratch' if self.run_count == 1 else f'scratch-{self.run_count}')
        args = [str(RUNTIME), 'run', '--workspace', str(self.root), '--job-scratch', str(scratch)]
        if profile is None and argv[0] == PYTHON:
            profile = self.profile()
        if profile is not None:
            args += ['--profile', str(profile)]
        result = subprocess.run(args + ['--'] + argv, capture_output=True, timeout=limit)
        # Payload stderr need not end with a newline; the event can follow it
        # immediately. Decode the runtime's JSON suffix, not the entire line.
        events = []
        for line in result.stderr.splitlines():
            _, marker, suffix = line.rpartition(b'{"backend":')
            if marker:
                try:
                    events.append(json.loads(marker + suffix))
                except ValueError:
                    pass
        event = next((event for event in events if event.get('event') == 'SandboxExited'), None)
        self.assertIsNotNone(event, result.stderr)
        if event is not None and event['cleanup']['completed'] is False:
            self.assertEqual(result.returncode, 125, result.stderr)
            result.workload_exit = event['exit_code']
        else:
            result.workload_exit = result.returncode
        return result
    def sdk_result(self, argv, *, options=None, **kwargs):
        from hypershell import Sandbox, CleanupError
        with self.assertRaises(CleanupError) as caught:
            with Sandbox(**(options or {})) as sandbox:
                sandbox.run(argv, **kwargs)
        return caught.exception.details['result']
    def profile(self, *, extra='', read=None):
        text = (ROOT / 'profiles/macos/python-code.toml').read_text()
        text = text.replace('readonly = [', 'readonly = [' + json.dumps(str(Path(sys.base_prefix).resolve())) + ', ')
        if read:
            text = text.replace('readonly = [', 'readonly = [' + json.dumps(str(read)) + ', ')
        path = self.root / 'profile.toml'
        path.write_text(text + extra)
        return path
    def test_probe_and_preparation(self):
        p = subprocess.run([str(RUNTIME), 'check', '--probe-only', '--json'], capture_output=True, timeout=10)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)['probe']['issues'], [])
        p = subprocess.run([str(RUNTIME), 'check', '--workspace', str(self.root), '--json'], capture_output=True, timeout=10)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(json.loads(p.stdout)['workload_executed'])
    def test_native_probe_reports_denial_and_successful_exec(self):
        p = subprocess.run([str(RUNTIME), '__seatbelt_probe'], env={},
            capture_output=True, timeout=3)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout, b'')
        self.assertEqual(p.stderr, b'hypershell probe: hosts read denied with EPERM\n')

    def test_confined_task_cannot_reapply_compiled_probe(self):
        from hypershell.client import bundled_runtime_path
        runtime = str(bundled_runtime_path())
        self.assertEqual(self.sdk_result([runtime, '--version']).exit_code, 0)
        result = self.sdk_result([runtime, '__seatbelt_probe'])
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn(b'Operation not permitted', result.stderr)
        self.assertFalse(result.cleanup_completed)

    def test_unconfirmed_descendants_retain_scratch_and_report_failure(self):
        p = self.run_cli(['/usr/bin/true'])
        self.assertEqual(p.returncode, 125, p.stderr)
        self.assertTrue((self.root / 'scratch').is_dir())
        events = [json.loads(line) for line in p.stderr.splitlines()
                  if line.startswith(b'{')]
        self.assertEqual(events[-1]['cleanup'],
                         {'scope': 'process_group', 'completed': False})
        self.assertFalse(events[-1]['reaped'])

    def test_capture_exit_and_cleanup(self):
        p = self.run_cli(['/bin/sh', '-c', 'printf out; printf err >&2; exit 7'])
        self.assertEqual(p.workload_exit, 7, p.stderr)
        self.assertEqual(p.stdout, b'out')
        self.assertIn(b'err', p.stderr)
        self.assertIn(b'"reaped":false', p.stderr)
        self.assertTrue((self.root / 'scratch').exists())
    def test_allow_then_deny_same_file(self):
        secret = self.root / 'sensitive " file'
        secret.write_text('sentinel')
        p = self.run_cli(['/bin/cat', str(secret)], profile=self.profile(read=secret))
        self.assertEqual(p.workload_exit, 0, p.stderr)
        self.assertEqual(p.stdout, b'sentinel')
        p = self.run_cli(['/bin/cat', str(secret)])
        self.assertNotEqual(p.workload_exit, 0)
        self.assertIn(b'Operation not permitted', p.stderr)
        self.assertEqual(secret.read_text(), 'sentinel')
    def test_private_tmp_write_and_forbidden_host_write(self):
        p = self.run_cli([PYTHON, '-c', "import os,pathlib; p=pathlib.Path(os.environ['TMPDIR'])/'file'; p.write_text('ok'); print(p.read_text())"])
        self.assertEqual(p.workload_exit, 0, p.stderr)
        self.assertEqual(p.stdout, b'ok\n')
        target = self.root / 'outside'
        p = self.run_cli(['/bin/sh', '-c', 'echo changed > "$1"', 'sh', str(target)])
        self.assertNotEqual(p.workload_exit, 0)
        self.assertFalse(target.exists())
    def test_symlink_interpreter_and_script(self):
        script = self.root / 'script.py'
        script.write_text("print('script-ok')")
        link = self.root / 'python-link'
        link.symlink_to(PYTHON)
        p = self.run_cli([str(link), str(script)], profile=self.profile(read=script))
        self.assertEqual(p.workload_exit, 0, p.stderr)
        self.assertEqual(p.stdout, b'script-ok\n')
    def test_network_denial_has_host_positive(self):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0)); listener.listen()
            port = listener.getsockname()[1]
            with socket.create_connection(('127.0.0.1', port), timeout=1):
                connection, _ = listener.accept(); connection.close()
            code = f"import socket; s=socket.socket(); print(s.connect_ex(('127.0.0.1',{port})))"
            p = self.run_cli([PYTHON, '-c', code])
            self.assertEqual(p.workload_exit, 0, p.stderr)
            self.assertIn(int(p.stdout), (errno.EPERM, errno.EACCES))
    def test_udp_and_unix_network_denied(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            address = str(self.root / 'socket')
            listener.bind(address); listener.listen()
            for family, kind, target in [(socket.AF_INET, socket.SOCK_DGRAM, ('127.0.0.1', 9)),
                                          (socket.AF_UNIX, socket.SOCK_STREAM, address)]:
                code = f"import socket; s=socket.socket({family},{kind}); s.connect({target!r})"
                host = subprocess.run([PYTHON, '-c', code], capture_output=True)
                self.assertEqual(host.returncode, 0, host.stderr)
                p = self.run_cli([PYTHON, '-c', code], profile=self.profile(read=self.root))
                self.assertNotEqual(p.workload_exit, 0)
                self.assertIn(b'Operation not permitted', p.stderr)
    def test_uname_and_ctypes_import(self):
        code = "import os, ctypes; info = os.uname(); print(info.sysname, info.machine); ctypes.CDLL('/usr/lib/libSystem.B.dylib')"
        result = self.run_cli([PYTHON, '-I', '-S', '-c', code])
        self.assertEqual(result.workload_exit, 0, result.stderr)
        self.assertEqual(result.stdout, b'Darwin arm64\n')

    def test_sysctl_cannot_read_host_process_arguments_or_environment(self):
        # Use a test-owned host process. Never inspect unrelated processes.
        sentinel = 'hypershell-test-only-environment-sentinel'
        environment = dict(os.environ, HYPERSHELL_TEST_SENTINEL=sentinel)
        argument = 'hypershell-test-only-argument-sentinel'
        code = r"""
import ctypes, errno, json, os, sys
libc = ctypes.CDLL('/usr/lib/libSystem.B.dylib', use_errno=True)
libc.sysctl.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_uint,
                       ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
                       ctypes.c_void_p, ctypes.c_size_t]
results = []
for selector in (38, 49):  # KERN_PROCARGS and KERN_PROCARGS2
    pid = os.getpid() if sys.argv[1] == 'self' else int(sys.argv[1])
    mib = (ctypes.c_int * 3)(1, selector, pid)
    data = ctypes.create_string_buffer(1024 * 1024)
    size = ctypes.c_size_t(len(data))
    ctypes.set_errno(0)
    result = libc.sysctl(mib, 3, data, ctypes.byref(size), None, 0)
    results.append({'selector': selector, 'returned': result, 'errno': ctypes.get_errno(),
                    'argument_visible': b'hypershell-test-only-argument-sentinel' in data.raw[:size.value],
                    'environment_visible': b'hypershell-test-only-environment-sentinel' in data.raw[:size.value]})
print(json.dumps(results))
"""
        with subprocess.Popen([PYTHON, '-I', '-S', '-c', 'import time; time.sleep(30)', argument],
                              env=environment) as host:
            try:
                positive = subprocess.run([PYTHON, '-I', '-S', '-c', code, str(host.pid)],
                                          capture_output=True, timeout=5)
                self.assertEqual(positive.returncode, 0, positive.stderr)
                positive_result = json.loads(positive.stdout)[1]
                self.assertEqual(positive_result['returned'], 0, positive.stdout)
                self.assertTrue(positive_result['argument_visible'], positive.stdout)
                self.assertTrue(positive_result['environment_visible'], positive.stdout)
                own = self.run_cli([PYTHON, '-I', '-S', '-c', code, 'self'])
                self.assertEqual(own.workload_exit, 0, own.stderr)
                self.assertEqual(json.loads(own.stdout)[1]['returned'], 0, own.stdout)
                result = self.run_cli([PYTHON, '-I', '-S', '-c', code, str(host.pid)])
                self.assertEqual(result.workload_exit, 0, result.stderr)
                for record in json.loads(result.stdout):
                    with self.subTest(selector=record['selector']):
                        self.assertEqual(record['returned'], -1, result.stdout)
                        self.assertIn(record['errno'], (errno.EPERM, errno.EACCES), result.stdout)
                        self.assertFalse(record['argument_visible'], result.stdout)
                        self.assertFalse(record['environment_visible'], result.stdout)
            finally:
                host.terminate()
                host.wait(timeout=5)

    def test_explicit_device_deny_is_enforced(self):
        profile = self.profile()
        profile.write_text(profile.read_text().replace('[fs]', '[fs]\ndeny = ["/dev/null"]'))
        result = self.run_cli(['/bin/cat', '/dev/null'], profile=profile)
        self.assertNotEqual(result.workload_exit, 0)
        self.assertIn(b'Operation not permitted', result.stderr)
        self.assertTrue((self.root / 'scratch').exists())

    def test_unconfirmed_cleanup_retains_payload_directory_permissions(self):
        code = """
import os, pathlib
root = pathlib.Path.cwd()
(root / 'a' / 'b').mkdir(parents=True)
(root / 'a' / 'b' / 'file').write_text('test-only')
for path in (root / 'a' / 'b', root / 'a', root):
    os.chmod(path, 0)
print('finished')
"""
        result = self.run_cli([PYTHON, '-c', code])
        self.assertEqual(result.workload_exit, 0, result.stderr)
        self.assertEqual(result.stdout, b'finished\n')
        self.assertTrue((self.root / 'scratch').exists())
        # This test payload has no children; restore its own fixture for teardown.
        for path in (self.root / 'scratch', self.root / 'scratch/a', self.root / 'scratch/a/b'):
            path.chmod(0o700)

    def test_sigterm_cancels_and_retains_unconfirmed_scratch(self):
        marker = self.root / 'scratch/tmp/started'
        args = [str(RUNTIME), 'run', '--workspace', str(self.root), '--job-scratch', str(self.root / 'scratch'),
                '--', '/bin/sh', '-c', 'touch "$TMPDIR/started"; sleep 30']
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            deadline = time.monotonic() + 5
            while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(.01)
            try:
                self.assertTrue(marker.exists(), 'payload did not start')
                process.send_signal(signal.SIGTERM)
                _, stderr = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 143, stderr)
                self.assertTrue((self.root / 'scratch').exists())
            finally:
                if process.poll() is None: process.kill(); process.wait()
    def test_missing_executable_is_setup_failure(self):
        p = self.run_cli(['/nonexistent-hypershell-program'])
        self.assertEqual(p.workload_exit, 127, p.stderr)
    def helper(self, profile, argv, inherited=None, env=None):
        read_fd, write_fd = os.pipe()
        try:
            fds = tuple(sorted({3, read_fd, write_fd} | (set() if inherited is None else {inherited})))
            def setup():
                os.setsid()
                os.dup2(write_fd, 3)
                os.set_inheritable(3, True)
            helper_env = {'PATH':'/usr/bin:/bin', **{
                'HYPERSHELL_TARGET_ENV_' + key:value for key,value in (env or {}).items()}}
            with subprocess.Popen([str(RUNTIME), '__seatbelt_exec', profile, *argv],
                                  pass_fds=fds, preexec_fn=setup, env=helper_env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                os.close(write_fd); write_fd = None
                try:
                    stdout, stderr = process.communicate(timeout=5)
                finally:
                    if process.poll() is None:
                        os.killpg(process.pid, signal.SIGKILL); process.wait()
                frame = os.read(read_fd, 32)
                return process.returncode, stdout, stderr, frame
        finally:
            os.close(read_fd)
            if write_fd is not None: os.close(write_fd)

    def test_helper_seatbelt_and_exec_failures_never_run_target(self):
        marker = self.root / 'must-not-exist'
        target = ['/bin/sh', 'sh', '-c', 'echo BAD > ' + str(marker)]
        for profile, argv, expected in [
            ('(', target, errno.EPERM),
            ('(version 1)(allow default)(deny process-exec)', target, errno.EPERM),
            ('(version 1)(allow default)', ['/hypershell-missing', 'missing'], errno.ENOENT),
        ]:
            with self.subTest(profile=profile, argv=argv):
                code, stdout, stderr, frame = self.helper(profile, argv)
                self.assertEqual(code, 126, stderr)
                self.assertEqual(stdout, b'')
                self.assertEqual(frame, b'RE' + expected.to_bytes(4, sys.byteorder))
                self.assertFalse(marker.exists())

    def test_helper_closes_inherited_fds_before_target_exec(self):
        secret = self.root / 'secret'; secret.write_text('SECRET')
        with secret.open('rb') as inherited:
            fd = fcntl.fcntl(inherited, fcntl.F_DUPFD_CLOEXEC, 10)
        try:
            command = f'if /bin/cat /dev/fd/{fd}; then exit 99; else echo closed; fi'
            code, stdout, stderr, frame = self.helper('(version 1)(allow default)',
                ['/bin/sh', 'sh', '-c', command], fd)
        finally:
            os.close(fd)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stdout, b'closed\n')
        self.assertEqual(frame, b'R')

    def test_helper_target_environment_is_applied_only_after_seatbelt(self):
        dyld_log = self.root / 'outside-dyld-log'
        profile = '(version 1)(deny default)(allow process-exec)(allow file-read*)'
        code, stdout, stderr, frame = self.helper(profile,
            ['/bin/echo', 'echo', 'ok'], env={'DYLD_PRINT_LIBRARIES': '1',
                'DYLD_PRINT_TO_FILE': str(dyld_log)})
        self.assertEqual(code, 0, stderr)
        self.assertEqual(frame, b'R')
        self.assertFalse(dyld_log.exists())
        code, stdout, stderr, frame = self.helper(profile,
            ['/usr/bin/printenv', 'printenv', 'HYPERSHELL_TARGET_ONLY'],
            env={'HYPERSHELL_TARGET_ONLY': 'preserved'})
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stdout, b'preserved\n')
        self.assertEqual(frame, b'R')

    def test_sdk_timeout_output_budget_and_repeat(self):
        options = {'profile': str(self.profile())}
        p = self.sdk_result(['/bin/echo', 'ok'], options=options)
        self.assertTrue(p.execution_ok)
        self.assertFalse(p.reaped)
        self.assertEqual(p.cleanup, {'scope': 'process_group', 'completed': False})
        self.assertEqual(p.stdout, b'ok\n')
        self.assertEqual(self.sdk_result(['/usr/bin/false'], options=options).exit_code, 1)
        self.assertTrue(self.sdk_result(['/bin/sleep', '10'], options=options, timeout=.05).timed_out)
        p = self.sdk_result([PYTHON, '-c', "print('x'*10000)"], options=options, max_output_bytes=64)
        self.assertEqual(p.reason['kind'], 'output_limit')
        self.assertLessEqual(len(p.stdout) + len(p.stderr), 64)
    def test_sdk_hard_limit_rejected(self):
        from hypershell import Sandbox, HypershellError
        with Sandbox(max_processes=2) as sandbox:
            with self.assertRaises(HypershellError): sandbox.run(['/usr/bin/true'])
    def test_sdk_close_cancels_running_job(self):
        from hypershell import Sandbox
        sandbox = Sandbox()
        errors = []
        def run():
            try: sandbox.run(['/bin/sleep', '30'])
            except BaseException as e: errors.append(e)
        thread = threading.Thread(target=run)
        thread.start(); time.sleep(.3)
        from hypershell import CleanupError
        with self.assertRaises(CleanupError): sandbox.close()
        thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertTrue(errors)

    def test_readme_quickstart_reports_unconfirmed_cleanup(self):
        result = self.sdk_result(["/usr/bin/true"], options={'network': 'none'}, timeout=2, max_output_bytes=65536)
        self.assertTrue(result.execution_ok)
        self.assertFalse(result.cleanup_completed)
        self.assertFalse(result.ok)
        out = self.sdk_result(["/bin/sh", "-c", "pwd"], env={"LANG": "C"})
        self.assertTrue(out.execution_ok)
        self.assertTrue(out.stdout)

    def test_bin_sh_has_no_loader_noise(self):
        # /bin/sh opens /private/var/select/sh; the default profile must allow
        # it so success does not carry a stray "Operation not permitted" line.
        p = self.run_cli(["/bin/sh", "-c", "exit 0"])
        self.assertEqual(p.workload_exit, 0, p.stderr)
        self.assertNotIn(b"/private/var/select", p.stderr)

    def test_cli_argument_errors_exit_2(self):
        # Argument/usage errors must exit 2 (docs/cli.md), matching Linux,
        # rather than the generic 125.
        for argv, message in [
            (["bogus"], b"unsupported macOS command"),
            (["run", "--bogus", "--", "/usr/bin/true"], b"unsupported macOS option"),
            (["run"], b"run requires -- COMMAND"),
            (["serve"], b"macOS serve requires --stdio"),
        ]:
            p = subprocess.run([str(RUNTIME)] + argv, capture_output=True, timeout=10)
            self.assertEqual(p.returncode, 2, (argv, p.stderr))
            self.assertIn(message, p.stderr)

if __name__ == '__main__': unittest.main()
