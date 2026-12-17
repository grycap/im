import os
import re
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace

from IM.ssh_bootstrap import SSHBootstrap


class TestSSHBootstrapScript(unittest.TestCase):
    def run_bootstrap(self, responses):
        requests = []
        pending = iter(responses)

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                requests.append((self.path, self.headers.get('Authorization')))
                status, body = next(pending, (500, 'unexpected extra POST'))
                self.send_response(status)
                self.end_headers()
                self.wfile.write(body.encode())

            def log_message(self, format, *args):
                pass

        with HTTPServer(('127.0.0.1', 0), Handler) as server, tempfile.TemporaryDirectory() as workdir:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                vm = SimpleVM()
                script = SSHBootstrap.issue_script(f'http://127.0.0.1:{server.server_port}', vm)
                token_header, = re.findall(r'Authorization: (IM-SSH-Bootstrap [0-9a-f]{64})', script)
                script = script.replace('/var/lib/im', './im').replace('/etc/cron.d/reverse_ssh', './reverse_ssh.cron')
                result = subprocess.run(['sh', '-c', 'sleep() { :; }; ' + script], cwd=workdir,
                                        env={**os.environ, 'TMPDIR': workdir, 'NO_PROXY': '127.0.0.1'},
                                        timeout=10, capture_output=True)
                self.assertEqual(requests, [('/infrastructures/inf/vms/5/command', token_header)] * len(responses))
                cron = Path(workdir, 'reverse_ssh.cron')
                cron_entry = cron.read_text() if cron.exists() else None
                command = Path(workdir, 'im', 'reverse_ssh.sh')
                mode = command.stat().st_mode & 0o777 if command.exists() else None
                ran = Path(workdir, 'ran').exists()
                return result.returncode, cron_entry, mode, ran
            finally:
                server.shutdown()
                worker.join(timeout=5)

    def test_wait_then_install_and_execute_local_reconnect_command(self):
        status, cron, mode, ran = self.run_bootstrap([(200, 'wait'), (200, 'touch ran')])
        self.assertEqual(status, 0)
        self.assertTrue(ran)
        self.assertEqual(mode, 0o700)
        self.assertEqual(cron, "*/1 * * * * root pgrep -f '[s]sh -N -R 20005:' >/dev/null || sh ./im/reverse_ssh.sh\n")
        pattern, = re.findall(r"pgrep -f '([^']+)'", cron)
        self.assertRegex('ssh -N -R 20005:localhost:22 master', pattern)
        self.assertNotRegex(cron, pattern)

    def test_error_response_is_never_executed(self):
        status, cron, mode, ran = self.run_bootstrap([(403, 'touch ran')])
        self.assertNotEqual(status, 0)
        self.assertIsNone(cron)
        self.assertIsNone(mode)
        self.assertFalse(ran)

    def test_no_tunnel_needed_leaves_no_reconnect_job(self):
        self.assertEqual(self.run_bootstrap([(200, 'true')]), (0, None, None, False))


class SimpleVM:
    inf = SimpleNamespace(id='inf')
    creation_im_id = 5

    def getSSHReversePort(self):
        return 20005
