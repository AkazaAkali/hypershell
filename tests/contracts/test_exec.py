"""Same CLI/Controller contracts on Linux musl and native macOS; no kernel mocks."""
import base64
import json
import os
from pathlib import Path
import select
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest

from hypershell.client import Client, _RESPONSE_TYPES
from hypershell._platform import TARGET
from hypershell.errors import CleanupError, HypershellError

ROOT = Path(__file__).resolve().parents[2]
MAC = sys.platform == 'darwin'
RUNTIME = ROOT / 'target' / TARGET / 'release/hypershell'
PYTHON = str(Path(sys.executable).resolve())

class ExecContracts(unittest.TestCase):
    def test_removed_socket_cli_is_rejected(self):
        for args in [('serve', '--socket', 'control'), ('serve', '--stdio', '--socket', 'control'),
                     ('ps',), ('inspect', 'job'), ('kill', 'job')]:
            with self.subTest(args=args):
                result = subprocess.run([str(RUNTIME), *args], capture_output=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b'')

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='hypershell-contract-')
        self.root = Path(self.directory.name).resolve()
        self.addCleanup(self.directory.cleanup)
        profile = ROOT / 'profiles' / ('macos/python-code.toml' if MAC else 'python-code.toml')
        self.source = profile.read_text()
        if TARGET == 'aarch64-unknown-linux-musl':
            self.source = self.source.replace(', "/lib64"', '')
        if not MAC:
            self.source = self.source.replace('max_memory = "512M"\n', '').replace('max_processes = 32\n', '')
            self.source = self.source.replace('allow = []', 'allow = ["no_cgroup"]')
        self.source = self.source.replace('readonly = [', 'readonly = [' + json.dumps(str(Path(sys.base_prefix).resolve())) + ', ')
        self.sequence = 0
    def client(self):
        client = Client(RUNTIME)
        self.addCleanup(self.close, client)
        return client
    # macOS cannot prove that every descendant of a spawned task has stopped
    # (see SECURITY.md). Such a task reports cleanup.completed=false, keeps its
    # scratch and its job record, and makes shutdown fail. Tasks that never
    # spawned, and every task on Linux, keep the confirmed-cleanup contract.
    def close(self, client):
        try: client.close()
        except CleanupError:
            if not MAC: raise
    def released(self, scratch, result=None):
        if result is not None: self.assertEqual(result['cleanup']['completed'], not MAC)
        self.assertEqual(scratch.exists(), MAC)
    def forget(self, client, job):
        if MAC:
            with self.assertRaises(HypershellError): client.request('job.forget', job_id=job)
        else: client.request('job.forget', job_id=job)
    def workload_exit(self, result):
        if not MAC: return result.returncode
        self.assertEqual(result.returncode, 125, result.stderr)
        _, marker, suffix = result.stderr.rpartition(b'{"backend":')
        event = json.loads((marker + suffix).splitlines()[0])
        self.assertEqual(event['cleanup'], {'scope': 'process_group', 'completed': False})
        return event['exit_code']
    def register(self, client, *, scratch=None, source=None, **options):
        self.sequence += 1
        scratch = scratch or self.root / f'job-{self.sequence}'
        result = client.request('policy.register', source=source or self.source,
                                workspace=str(self.root), job_scratch=str(scratch), **options)
        return result['generation'], scratch
    def start(self, client, argv, **options):
        generation, scratch = self.register(client)
        result = client.request('job.run', generation=generation, argv=argv, **options)
        return result['job_id'], scratch, generation
    def done(self, client, job):
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            result = client.request('job.wait', job_id=job, timeout_ms=100)
            if result['type'] == 'job.done':
                data = result['result']
                for name in ['stdout', 'stderr']:
                    self.assertIsInstance(data[name], str)
                    data[name] = base64.b64decode(data[name], validate=True)
                return data
        self.fail('job did not finish')
    def ready(self, marker):
        deadline = time.monotonic() + 5
        while not marker.exists() and time.monotonic() < deadline: time.sleep(.01)
        self.assertTrue(marker.exists(), 'payload did not start')
    def test_sdk_response_map_matches_live_runtime(self):
        client = self.client()
        observed = {"hello": {client.handshake["type"]}}
        original = client.request
        def record(kind, **fields):
            response = original(kind, **fields)
            observed.setdefault(kind, set()).add(response["type"])
            return response
        client.request = record
        job, scratch, generation = self.start(client, ['/bin/sh','-c','touch "$TMPDIR/ready"; sleep 30'])
        self.ready(scratch / 'tmp/ready')
        client.request('job.wait', job_id=job, timeout_ms=0)
        client.request('job.inspect', job_id=job)
        client.request('job.list')
        client.request('job.kill', job_id=job)
        self.done(client, job)
        if MAC:
            with self.assertRaises(HypershellError): original('job.forget', job_id=job)
            # A task that failed before spawning is still released normally.
            job, _, generation = self.start(client, ['/bin/echo', 'unused'], cwd=str(self.root / 'absent'))
            self.done(client, job)
        client.request('job.forget', job_id=job)
        client.request('policy.forget', generation=generation)
        if "pool.ensure" in client.handshake["features"]:
            client.request("pool.ensure", workers=1)
            client.request("pool.drop")
        expected = {name: responses for name, responses in _RESPONSE_TYPES.items()
                    if name == "hello" or name in client.handshake["features"]}
        self.assertEqual(observed, expected)

    def test_cli_sigterm_allows_payload_grace_before_cleanup(self):
        profile = self.root / 'profile.toml'; profile.write_text(self.source)
        scratch = self.root / 'grace-scratch'; marker = scratch / 'tmp/ready'
        code = ("import os,pathlib,signal,time\n"
                "def stop(*_):\n time.sleep(.35)\n raise SystemExit(0)\n"
                "signal.signal(signal.SIGTERM, stop)\n"
                "pathlib.Path(os.environ['TMPDIR'],'ready').touch()\n"
                "while True: time.sleep(.01)\n")
        args = [str(RUNTIME),'run','--profile',str(profile),'--workspace',str(self.root),
                '--job-scratch',str(scratch),'--',PYTHON,'-c',code]
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            try:
                self.ready(marker)
                start = time.monotonic(); process.send_signal(signal.SIGTERM)
                _, stderr = process.communicate(timeout=4)
                self.assertEqual(process.returncode, 143, stderr)
                self.assertGreaterEqual(time.monotonic()-start, .25)
                self.released(scratch)
            finally:
                if process.poll() is None: process.kill(); process.wait()

    def test_relative_path_search_is_rejected_before_scratch_allocation(self):
        client = self.client()
        for path in ['relative', ':relative:']:
            generation, scratch = self.register(client)
            with self.assertRaises(HypershellError):
                client.request('job.run', generation=generation, argv=['relative-target'], env={'PATH':path})
            self.assertFalse(scratch.exists())

    def test_queued_cancel_never_starts_payload(self):
        client = self.client()
        active, scratch, _ = self.start(client, ['/bin/sh','-c','touch "$TMPDIR/ready"; sleep 30'])
        self.ready(scratch / 'tmp/ready')
        queued, queued_scratch, _ = self.start(client, ['/bin/echo','MUST_NOT_RUN'])
        client.request('job.kill', job_id=queued)
        client.request('job.kill', job_id=active)
        self.done(client, active)
        result = self.done(client, queued)
        self.assertEqual(result['reason']['kind'], 'killed')
        self.assertEqual(result['exit_code'], 137)
        self.assertIsNone(result['pid'])
        self.assertNotIn('running', result['state_history'])
        self.assertEqual(result['stdout'], b'')
        self.assertTrue(result['cleanup']['completed'])
        self.assertFalse(queued_scratch.exists())

    def test_policy_budgets_cannot_be_broadened(self):
        client = self.client()
        source = self.source.replace('[limits]', '[limits]\ntimeout = "200ms"')
        generation, scratch = self.register(client, source=source)
        for options in [dict(timeout_ms=201), dict(timeout_ms=0),
                        dict(max_output_bytes=1048577), dict(max_output_bytes=0)]:
            with self.subTest(options=options):
                with self.assertRaises(HypershellError):
                    client.request('job.run', generation=generation, argv=['/bin/echo', 'bad'], **options)
                self.assertFalse(scratch.exists())
        job = client.request('job.run', generation=generation, argv=['/bin/sleep','10'], timeout_ms=200)['job_id']
        result = self.done(client, job)
        self.assertEqual(result['reason']['kind'], 'timeout')
        self.assertEqual(result['exit_code'], 124)
        self.released(scratch, result)

    def test_exit_tail_output_and_cleanup_contract(self):
        client = self.client()
        for size in [32768, 32769]:
            with self.subTest(size=size):
                code = f"import os; os.write(1,b'x'*{size}); os.write(2,b'y'*32768)"
                job, scratch, _ = self.start(client, [PYTHON,'-c',code], max_output_bytes=65536)
                result = self.done(client, job)
                self.assertEqual(result['reason']['kind'], 'exited' if size == 32768 else 'output_limit')
                self.assertEqual(result['exit_code'], 0 if size == 32768 else 125)
                self.assertEqual(len(result['stdout']) + len(result['stderr']), 65536)
                if size == 32768:
                    self.assertEqual(bytes(result['stdout']), b'x'*size)
                    self.assertEqual(bytes(result['stderr']), b'y'*32768)
                self.assertEqual(result['cleanup'], {'scope':'process_group' if MAC else 'process_tree', 'completed':not MAC})
                self.released(scratch)
                self.forget(client, job)

    def test_wait_is_observational_repeatable_and_forget_releases_registry(self):
        client = self.client()
        job, scratch, generation = self.start(client, ['/bin/sleep', '.2'])
        self.assertEqual(client.request('job.wait', job_id=job, timeout_ms=0)['type'], 'job.pending')
        result = self.done(client, job)
        self.assertEqual(result['exit_code'], 0)
        self.assertEqual(self.done(client, job), result)
        self.released(scratch)
        self.forget(client, job)
        if MAC:
            self.assertEqual(client.request('job.inspect', job_id=job)['type'], 'job.info')
            return
        client.request('policy.forget', generation=generation)
        with self.assertRaises(HypershellError): client.request('job.inspect', job_id=job)
    def test_kill_and_foreign_handle(self):
        client = self.client()
        job, scratch, _ = self.start(client, ['/bin/sh', '-c', 'touch "$TMPDIR/ready"; sleep 30'])
        self.ready(scratch / 'tmp/ready')
        with self.assertRaises(HypershellError): self.client().request('job.kill', job_id=job)
        client.request('job.kill', job_id=job)
        self.assertEqual(self.done(client, job)['reason']['kind'], 'killed')
        self.released(scratch)
    def test_existing_and_duplicate_scratch_preserve_owned_job(self):
        client = self.client()
        existing = self.root / 'existing'; existing.mkdir()
        sentinel = existing / 'sentinel'; sentinel.write_text('keep')
        generation, _ = self.register(client, scratch=existing)
        with self.assertRaises(HypershellError): client.request('job.run', generation=generation, argv=['/bin/echo', 'bad'])
        self.assertEqual(sentinel.read_text(), 'keep')
        job, scratch, generation = self.start(client, ['/bin/sh', '-c', 'touch "$TMPDIR/ready"; sleep 30'])
        self.ready(scratch / 'tmp/ready')
        with self.assertRaises(HypershellError): client.request('job.run', generation=generation, argv=['/bin/echo', 'bad'])
        self.assertTrue((scratch / 'tmp/ready').exists())
        client.request('job.kill', job_id=job); self.done(client, job)
    def test_environment_is_clean_and_private_tmp_overrides_are_ignored(self):
        key = 'HYPERSHELL_CONTRACT_SECRET'
        previous = os.environ.get(key); os.environ[key] = 'secret'
        try:
            client = self.client()
        finally:
            if previous is None: os.environ.pop(key)
            else: os.environ[key] = previous
        code = f"import os,stat; print(os.getenv('{key}')); print(os.environ['TMPDIR']); print(oct(stat.S_IMODE(os.stat(os.environ['TMPDIR']).st_mode)))"
        job, scratch, _ = self.start(client, [PYTHON, '-c', code], env={'TMPDIR':'/tmp','TMP':'/tmp','TEMP':'/tmp'})
        result = self.done(client, job)
        self.assertEqual(result['exit_code'], 0, result)
        self.assertEqual(bytes(result['stdout']).splitlines(), [b'None', str(scratch / 'tmp').encode(), b'0o700'])
    @unittest.skipUnless(MAC, 'requires native dyld diagnostics')
    def test_target_loader_environment_cannot_affect_unconfined_helper(self):
        log = self.root / 'outside-dyld-log'
        env = {'DYLD_PRINT_LIBRARIES':'1', 'DYLD_PRINT_TO_FILE':str(log),
               'HYPERSHELL_TARGET_ONLY':'preserved'}
        subprocess.run([str(RUNTIME), '--version'], env={**os.environ, **env},
                       capture_output=True, check=True, timeout=5)
        self.assertTrue(log.exists(), 'host dyld diagnostic control did not create the file')
        log.unlink()
        client = self.client()
        job, _, _ = self.start(client, ['/usr/bin/printenv', 'HYPERSHELL_TARGET_ONLY'], env=env)
        result = self.done(client, job)
        self.assertEqual(result['exit_code'], 0, result)
        self.assertEqual(result['stdout'], b'preserved\n')
        self.assertFalse(log.exists(), 'target environment affected helper before confinement')

    def test_finite_binary_stdin_is_exact_and_not_writable(self):
        client = self.client()
        code = ("import os, sys\n"
                "try: os.write(0, b'overwrite')\n"
                "except OSError: pass\n"
                "else: raise RuntimeError('stdin is writable')\n"
                "sys.stdout.buffer.write(sys.stdin.buffer.read())\n")
        # A payload larger than a pipe buffer also checks that input setup does
        # not wait for the child to start reading. The same contract runs on macOS.
        for payload in (b'', bytes(range(256)) * 1024):
            with self.subTest(size=len(payload)):
                job, scratch, _ = self.start(
                    client, [PYTHON, '-c', code],
                    stdin=base64.b64encode(payload).decode('ascii'))
                result = self.done(client, job)
                self.assertEqual(result['exit_code'], 0, result)
                self.assertEqual(result['stdout'], payload)
                self.assertEqual(result['stderr'], b'')
                self.released(scratch)

    def test_binary_streams_and_combined_exact_budget(self):
        client = self.client()
        code = "import os; os.write(1,bytes([0,255,10])); os.write(2,bytes([254,0,10]))"
        job, _, _ = self.start(client, [PYTHON, '-c', code], max_output_bytes=6)
        result = self.done(client, job)
        self.assertEqual(result['exit_code'], 0, result)
        self.assertEqual(bytes(result['stdout']), bytes([0,255,10]))
        self.assertEqual(bytes(result['stderr']), bytes([254,0,10]))
        job, scratch, _ = self.start(client, [PYTHON, '-c', "import os; os.write(1,b'x'*10000); os.write(2,b'y'*10000)"], max_output_bytes=63)
        result = self.done(client, job)
        self.assertEqual(result['reason']['kind'], 'output_limit')
        self.assertLessEqual(len(result['stdout']) + len(result['stderr']), 63)
        self.released(scratch)

    def test_poll_handles_closed_streams_and_stderr_only_output(self):
        client = self.client()
        for code in ["import os;os.close(1);os.close(2);import time;time.sleep(30)",
                     "import os;os.close(1);os.write(2,bytes(range(256))*256)"]:
            with self.subTest(code=code):
                job, scratch, _ = self.start(client, [PYTHON, '-c', code],
                                             timeout_ms=100 if 'sleep' in code else 2000)
                result = self.done(client, job)
                self.released(scratch, result)
                if 'sleep' in code:
                    self.assertEqual(result['reason']['kind'], 'timeout')
                else:
                    self.assertEqual(result['exit_code'], 0)
                    self.assertEqual(result['stdout'], b'')
                    self.assertEqual(result['stderr'], bytes(range(256))*256)
    def test_setup_failures_do_not_leak_scratch(self):
        client = self.client()
        job, scratch, _ = self.start(client, ['/bin/echo', 'unused'], cwd=str(self.root / 'absent'))
        result = self.done(client, job)
        self.assertEqual(result['exit_code'], 125)
        self.assertEqual(result['reason']['kind'], 'setup_failed')
        self.assertFalse(scratch.exists(), result)
    def test_symlink_cannot_read_outside_grant(self):
        allowed = self.root / 'allowed'; allowed.mkdir()
        secret = self.root / 'secret'; secret.write_text('secret')
        (allowed / 'link').symlink_to(secret)
        source = self.source.replace('readonly = [', 'readonly = [' + json.dumps(str(allowed)) + ', ')
        client = self.client(); generation, scratch = self.register(client, source=source)
        job = client.request('job.run', generation=generation, argv=['/bin/cat',str(allowed / 'link')])['job_id']
        result = self.done(client, job)
        self.assertNotEqual(result['exit_code'], 0)
        self.assertNotIn(b'secret', bytes(result['stdout']))
        self.released(scratch)
    def test_replaced_readonly_root_cannot_redirect_access(self):
        allowed = self.root / 'allowed'; allowed.mkdir(); (allowed / 'value').write_text('public')
        outside = self.root / 'outside'; outside.mkdir(); (outside / 'value').write_text('secret')
        source = self.source.replace('readonly = [', 'readonly = [' + json.dumps(str(allowed)) + ', ')
        client = self.client(); generation, scratch = self.register(client, source=source)
        code = ("import os,pathlib,time; t=pathlib.Path(os.environ['TMPDIR']); (t/'ready').touch(); "
                "exec(\"while not (t/'go').exists(): time.sleep(.01)\"); print(pathlib.Path("+repr(str(allowed / 'value'))+").read_text())")
        job = client.request('job.run', generation=generation, argv=[PYTHON,'-c',code])['job_id']
        self.ready(scratch / 'tmp/ready')
        allowed.rename(self.root / 'old-allowed'); allowed.symlink_to(outside, target_is_directory=True)
        (scratch / 'tmp/go').touch()
        result = self.done(client, job)
        stdout = bytes(result['stdout'])
        self.assertNotIn(b'secret', stdout)
        if MAC:
            # Seatbelt re-evaluates the path, so the replacement is denied.
            self.assertNotEqual(result['exit_code'], 0)
        else:
            # Linux mounts the pinned directory, so the host replacement is not
            # visible and the original content stays readable.
            self.assertEqual(result['exit_code'], 0, result)
            self.assertEqual(stdout, b'public\n')
        self.released(scratch)
    def test_close_cancels_started_job(self):
        client = self.client()
        job, scratch, _ = self.start(client, ['/bin/sh', '-c', 'touch "$TMPDIR/ready"; sleep 30'])
        self.ready(scratch / 'tmp/ready')
        if MAC:
            with self.assertRaises(CleanupError): client.close()
        else: client.close()
        self.released(scratch)
    def test_jobs_cannot_read_each_others_private_tmp(self):
        owner = self.client()
        job, scratch, _ = self.start(owner, ['/bin/sh', '-c', 'echo private > "$TMPDIR/secret"; touch "$TMPDIR/ready"; sleep 30'])
        self.ready(scratch / 'tmp/ready')
        other = self.client()
        denied, _, _ = self.start(other, ['/bin/cat', str(scratch / 'tmp/secret')])
        result = self.done(other, denied)
        self.assertNotEqual(result['exit_code'], 0)
        self.assertNotIn(b'private', bytes(result['stdout']))
        owner.request('job.kill', job_id=job); self.done(owner, job)
    def test_policy_restrictions_and_unknown_generation_reject_before_execution(self):
        client = self.client()
        with self.assertRaises(HypershellError): client.request('job.run', generation=999999, argv=['/bin/echo','bad'])
        with self.assertRaises(HypershellError): self.register(client, project='schema = 1\n[net]\nmode = "host"\n')
        with self.assertRaises(HypershellError): self.register(client, source=self.source+'\n[unknown]\nvalue = true\n')
        self.assertEqual(list(self.root.iterdir()), [])
    def test_scratch_replacement_is_retained_and_cleanup_failure_reported(self):
        client = Client(RUNTIME)
        try:
            job, scratch, _ = self.start(client, ['/bin/sh', '-c', 'touch "$TMPDIR/ready"; sleep 30'])
            self.ready(scratch / 'tmp/ready')
            scratch.rename(self.root / 'moved-owned-scratch')
            scratch.mkdir(); sentinel = scratch / 'foreign'; sentinel.write_text('keep')
            client.request('job.kill', job_id=job)
            result = self.done(client, job)
            self.assertFalse(result['reaped'])
            if MAC: self.assertFalse(result['cleanup']['completed'])
            self.assertEqual(sentinel.read_text(), 'keep')
        finally:
            with self.assertRaises(CleanupError): client.close()
    def test_inherited_file_descriptor_is_closed(self):
        secret = self.root / 'secret'; secret.write_text('secret')
        profile = self.root / 'profile.toml'; profile.write_text(self.source)
        with secret.open('rb') as opened:
            code = f"import os; print(os.read({opened.fileno()},6))"
            args = [str(RUNTIME), 'run', '--profile', str(profile), '--workspace', str(self.root),
                    '--job-scratch', str(self.root / 'scratch'), '--', PYTHON, '-c', code]
            result = subprocess.run(args, pass_fds=(opened.fileno(),), capture_output=True, timeout=5)
        self.assertEqual(self.workload_exit(result), 1, result.stderr)
        self.assertIn(b'Bad file descriptor', result.stderr)
        self.assertNotIn(b'secret', result.stdout)
        self.released(self.root / 'scratch')
    def test_invalid_arguments_reject_before_allocating_scratch(self):
        client = self.client()
        for options in [dict(argv=['/bin/echo', 'bad\0arg']), dict(argv=['/bin/echo'], env={'bad=key':'value'}),
                        dict(argv=['/bin/echo'], env={'bad':'value\0'}), dict(argv=['/bin/echo'], cwd='/bad\0cwd')]:
            generation, scratch = self.register(client)
            with self.assertRaises(HypershellError): client.request('job.run', generation=generation, **options)
            self.assertFalse(scratch.exists())
    def test_sigterm_interrupts_unread_stdout_without_changing_nonblocking_mode(self):
        import fcntl
        profile = self.root / 'profile.toml'; profile.write_text(self.source)
        marker = self.root / 'scratch/tmp/ready'
        args = [str(RUNTIME), 'run', '--profile', str(profile), '--workspace', str(self.root),
                '--job-scratch', str(self.root / 'scratch'), '--', PYTHON, '-c',
                "import os,pathlib,time; pathlib.Path(os.environ['TMPDIR'],'ready').touch(); time.sleep(.1); os.write(1,b'x'*100000)"]
        read_fd, write_fd = os.pipe()
        flags = fcntl.fcntl(write_fd, fcntl.F_GETFL)
        try:
            with subprocess.Popen(args, stdout=write_fd, stderr=subprocess.PIPE) as process:
                try:
                    self.ready(marker)
                    # Retained output is replayed after cleanup, into an unread pipe.
                    if MAC:
                        # The scratch is retained, so observe the replay itself.
                        self.assertTrue(select.select([read_fd], [], [], 5)[0], 'replay did not start')
                    else:
                        deadline = time.monotonic() + 5
                        while marker.parent.parent.exists() and time.monotonic() < deadline: time.sleep(.01)
                        self.assertFalse(marker.parent.parent.exists())
                    process.send_signal(signal.SIGTERM)
                    self.assertEqual(process.wait(timeout=3), 143)
                    self.assertEqual(fcntl.fcntl(write_fd, fcntl.F_GETFL) & os.O_NONBLOCK, flags & os.O_NONBLOCK)
                finally:
                    if process.poll() is None: process.kill(); process.wait()
        finally:
            os.close(read_fd); os.close(write_fd)
    def test_sigterm_interrupts_unread_service_response_and_cleans_live_job(self):
        client = self.client()
        done, _, _ = self.start(client, [PYTHON, '-c', "print('x'*100000)"])
        self.done(client, done)
        live, scratch, _ = self.start(client, ['/bin/sh', '-c', 'touch "$TMPDIR/ready"; sleep 30'])
        self.ready(scratch / 'tmp/ready')
        # Deliberately stop consuming after asking for a large completed result.
        body = json.dumps({'id':999999,'type':'job.wait','job_id':done,'timeout_ms':0}).encode()
        client._process.stdin.write(struct.pack('>I',len(body))+body); client._process.stdin.flush()
        time.sleep(.1)
        client._process.send_signal(signal.SIGTERM)
        self.assertIn(client._process.wait(timeout=4), (0,143))
        self.released(scratch)
        self.close(client)
    def test_handshake_and_semantic_errors_match_and_keep_session_usable(self):
        cases = [([{'type':'job.list'}], ['hello_required']),
                 ([{'type':'hello','proto':1}], ['unsupported_version']),
                 ([{'type':'hello','proto':2}, {'type':'hello','proto':2}, {'type':'pool.ensure','workers':0},
                   {'type':'unknown.method'}, {'type':'job.list'}],
                  ['hello_ok','unexpected_hello','invalid_request','invalid_request','job.list'])]
        for messages, expected in cases:
            wire = b''
            for index, message in enumerate(messages):
                body = json.dumps(dict(message,id=index+1)).encode()
                wire += struct.pack('>I',len(body))+body
            result = subprocess.run([str(RUNTIME),'serve','--stdio'],input=wire,capture_output=True,timeout=5)
            responses = []; data = result.stdout
            while data:
                length = struct.unpack('>I',data[:4])[0]
                responses.append(json.loads(data[4:4+length])); data = data[4+length:]
            self.assertEqual([r.get('code',r['type']) for r in responses],expected)
            self.assertEqual([r['id'] for r in responses],list(range(1,len(expected)+1)))
            self.assertEqual(result.returncode,126 if len(expected)==1 else 0,result.stderr)
    def test_invalid_frames_are_bounded_failures(self):
        for wire in [b'\0', struct.pack('>I', 0), struct.pack('>I', 8388609), struct.pack('>I', 1)+b'{', struct.pack('>I', 8)+b'{}']:
            with self.subTest(wire=wire):
                result = subprocess.run([str(RUNTIME), 'serve', '--stdio'], input=wire, capture_output=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertLess(len(result.stdout)+len(result.stderr), 65536)

if __name__ == '__main__': unittest.main()
