import subprocess
import os
from scanner_core import BaseAuditor

class WindowsAuditor(BaseAuditor):
    def __init__(self):
        super().__init__()

    def _run_command(self, cmd):
        try:
            # Using powershell to execute commands
            full_cmd = f"powershell -Command \"{cmd}\""
            output = subprocess.check_output(full_cmd, shell=True, stderr=subprocess.DEVNULL).decode().strip()
            return output
        except Exception as e:
            return None

    def check_system_info(self):
        info = self._run_command("Get-ComputerInfo | Select-Object OsName, OsVersion, OsBuildNumber, CsProcessors | ConvertTo-Json")
        if info:
            self.add_result("System Info", "Collected", info, "INFO")
        
        # Check Hotfixes
        hotfixes = self._run_command("Get-HotFix | Measure-Object | Select-Object -ExpandProperty Count")
        if hotfixes:
            self.add_result("Hotfix Count", "Analyzed", f"Total Hotfixes: {hotfixes}", "INFO")

    def check_unquoted_service_paths(self):
        # Real check using wmic
        cmd = 'wmic service get name,displayname,pathname,startmode | findstr /i /v "c:\\windows\\\\" | findstr /i /v """'
        output = self._run_command(cmd)
        if output and len(output) > 10:
            self.add_result("Unquoted Service Paths", "VULNERABLE", output, "HIGH")
        else:
            self.add_result("Unquoted Service Paths", "Clean", "No unquoted service paths found", "LOW")

    def check_always_install_elevated(self):
        cmd = 'reg query HKCU\\Software\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated'
        output = self._run_command(cmd)
        if output and "0x1" in output:
            self.add_result("AlwaysInstallElevated", "VULNERABLE", "Registry key set to 1 (HKCU)", "CRITICAL")
        else:
            self.add_result("AlwaysInstallElevated", "Safe", "Not enabled", "LOW")

    def check_modifiable_services(self):
        # Simplified check for demonstration (usually requires accesschk)
        # We check for services where we have Write access. 
        # Since we can't easily run accesschk, we'll check for binaries in writable dirs.
        pass # Placeholder for complex logic

    def check_user_privileges(self):
        output = self._run_command("whoami /priv")
        if output:
            if "SeImpersonatePrivilege" in output:
                self.add_result("Token Privileges", "VULNERABLE", "SeImpersonatePrivilege found (Potatoes Exploit)", "CRITICAL")
            elif "SeDebugPrivilege" in output:
                self.add_result("Token Privileges", "WARNING", "SeDebugPrivilege found", "HIGH")
            else:
                self.add_result("Token Privileges", "Info", output, "INFO")

    def check_saved_credentials(self):
        # Cmdkey
        cmdkey = self._run_command("cmdkey /list")
        if cmdkey and "Target" in cmdkey:
            self.add_result("Stored Credentials (cmdkey)", "WARNING", cmdkey, "HIGH")
        
        # Unattended install files (Targeted search)
        paths = ["C:\\Windows\\Panther", "C:\\Windows\\Panther\\Unattend", "C:\\Windows\\System32\\Sysprep"]
        found_files = []
        for p in paths:
             cmd = f"Get-ChildItem -Path {p} -Include unattended.xml,sysprep.xml,sysprep.inf -File -ErrorAction SilentlyContinue | Select-Object FullName"
             res = self._run_command(cmd)
             if res:
                 found_files.append(res)
        
        if found_files:
            self.add_result("Unattended Install Files", "WARNING", "\n".join(found_files), "MEDIUM")

    def run_all(self):
        self.check_system_info()
        self.check_user_privileges()
        self.check_always_install_elevated()
        self.check_unquoted_service_paths()
        self.check_saved_credentials()
