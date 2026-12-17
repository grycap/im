"""One-time credentials for delivering a VM's reverse SSH command."""

from hashlib import sha256
from secrets import token_hex
from shlex import quote
from textwrap import dedent
from threading import Lock
from time import monotonic
from weakref import ref
from IM.config import Config


class SSHBootstrap:
    """Issue and validate one-time credentials for reverse SSH bootstrap."""
    AUTH_SCHEME = 'IM-SSH-Bootstrap'
    TOKEN_TTL = Config.SSH_BOOTSTRAP_TOKEN_TTL
    _lock = Lock()
    _tokens = {}

    @staticmethod
    def issue_script(base_url, vm):
        """Issue a credential and return a POSIX shell script scoped to a VM creation ID."""
        token = token_hex(32)
        inf_id, vm_id = str(vm.inf.id), str(vm.creation_im_id)
        with SSHBootstrap._lock:
            now = monotonic()
            for digest, (_, expires, target) in list(SSHBootstrap._tokens.items()):
                if expires <= now or target() is None:
                    del SSHBootstrap._tokens[digest]
            SSHBootstrap._tokens[sha256(token.encode()).digest()] = (
                (inf_id, vm_id), now + SSHBootstrap.TOKEN_TTL, ref(vm))

        url = quote(f'{base_url.rstrip("/")}/infrastructures/{inf_id}/vms/{vm_id}/command')
        script = dedent('''\
            umask 077
            tmp=$(mktemp) || exit 1
            trap 'rm -f "$tmp"' 0
            deadline=$(( $(date +%s) + @TTL@ ))

            while [ "$(date +%s)" -lt "$deadline" ]; do
                status=$(curl -q -sS --max-time 30 \\
                    --request POST \\
                    -o "$tmp" \\
                    -w "%{http_code}" \\
                    -H "Authorization: @SCHEME@ @TOKEN@" \\
                    -H "Accept: text/plain" \\
                    @URL@) || status=000

                case "$status" in
                    200)
                        case "$(cat "$tmp")" in
                            wait)
                                ;;
                            true)
                                exit 0
                                ;;
                            "")
                                exit 1
                                ;;
                            *)
                                install -d -m 700 /var/lib/im && \\
                                    install -m 700 "$tmp" /var/lib/im/reverse_ssh.sh || exit 1
                                sh /var/lib/im/reverse_ssh.sh || exit 1
                                cron_entry="*/1 * * * * root pgrep -f '[s]sh -N -R @PORT@:'"
                                cron_entry="$cron_entry >/dev/null || sh /var/lib/im/reverse_ssh.sh"
                                printf '%s\\n' "$cron_entry" > /etc/cron.d/reverse_ssh
                                exit $?
                                ;;
                        esac
                        ;;
                    000|5??)
                        ;;
                    *)
                        exit 1
                        ;;
                esac
                sleep 20
            done
            exit 1
        ''').strip()
        return (
            script.replace('@TTL@', str(SSHBootstrap.TOKEN_TTL))
            .replace('@SCHEME@', SSHBootstrap.AUTH_SCHEME)
            .replace('@TOKEN@', token)
            .replace('@URL@', url)
            .replace('@PORT@', str(vm.getSSHReversePort()))
        )

    @staticmethod
    def valid_token(token, inf_id, vm_id, vm=None, consume=False):
        """Check scope and expiry; optionally consume in the same critical section."""
        digest = sha256(token.encode()).digest()
        with SSHBootstrap._lock:
            entry = SSHBootstrap._tokens.get(digest)
            if entry is None:
                return False
            scope, expires, target_ref = entry
            target = target_ref()
            if expires <= monotonic() or target is None:
                del SSHBootstrap._tokens[digest]
                return False
            if scope != (str(inf_id), str(vm_id)) or (vm is not None and vm is not target):
                return False
            if consume:
                del SSHBootstrap._tokens[digest]
            return True
