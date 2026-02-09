import subprocess
import os
from scanner_core import BaseAuditor

class LinuxAuditor(BaseAuditor):
    def __init__(self):
        super().__init__()

    def _run_command(self, cmd):
        try:
            output = subprocess.check_output(cmd, shell=True, stderr=subprocess.DEVNULL).decode().strip()
            return output
        except:
            return None

    def check_kernel_info(self):
        kernel = self._run_command("uname -a")
        if kernel:
            self.add_result("Kernel Info", "Collected", kernel, "INFO")
            # Simple heuristic for old kernels (Example)
            if "2.6" in kernel:
                self.add_result("DirtyCOW Susceptibility", "WARNING", "Kernel 2.6 detected (Potential DirtyCOW)", "HIGH")

    def check_sudo_privileges(self):
        # Requires user interaction usually, but we check if we can run without password
        output = self._run_command("sudo -n -l")
        if output:
            self.add_result("Sudo Privileges", "VULNERABLE", output, "CRITICAL")
        else:
            self.add_result("Sudo Privileges", "Secure/Unknown", "Could not verify without password", "INFO")

    def check_suid_binaries(self):
        cmd = "find / -perm -u=s -type f 2>/dev/null"
        output = self._run_command(cmd)
        if output:
            dangerous = ['nmap', 'vim', 'find', 'bash', 'cp', 'mv', 'less', 'more']
            found_dangerous = []
            for line in output.split('\n'):
                name = os.path.basename(line)
                if name in dangerous:
                    found_dangerous.append(line)
            
            if found_dangerous:
                self.add_result("SUID Binaries", "VULNERABLE", f"Dangerous SUID binaries: {', '.join(found_dangerous)}", "CRITICAL")
            else:
                self.add_result("SUID Binaries", "Info", f"Found {len(output.splitlines())} SUID binaries", "INFO")

    def check_world_writable(self):
        # Check critical files
        critical = ["/etc/passwd", "/etc/shadow", "/etc/sudoers"]
        for f in critical:
            if os.path.exists(f) and os.access(f, os.W_OK):
                self.add_result("Writable Critical File", "VULNERABLE", f"{f} is world writable!", "CRITICAL")

    def check_cron_jobs(self):
        output = self._run_command("cat /etc/crontab")
        if output:
            self.add_result("Cron Jobs", "Info", output, "INFO")

    def run_all(self):
        self.check_kernel_info()
        self.check_sudo_privileges()
        self.check_suid_binaries()
        self.check_world_writable()
        self.check_cron_jobs()
