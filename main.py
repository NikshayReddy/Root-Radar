import argparse
import sys
import platform
from colorama import init, Fore, Style
from reporter import Reporter

# Import Auditors
try:
    if platform.system() == "Windows":
        from win_audit import WindowsAuditor
    elif platform.system() == "Linux":
        from lin_audit import LinuxAuditor
except ImportError as e:
    print(f"Error importing modules: {e}")
    sys.exit(1)

init(autoreset=True)

def banner():
    print(Fore.RED + Style.BRIGHT + r"""
    ____              __      ____            __           
   / __ \____  ____  / /_    / __ \____ _____/ /___ ______ 
  / /_/ / __ \/ __ \/ __/   / /_/ / __ `/ __  / __ `/ ___/ 
 / _, _/ /_/ / /_/ / /_    / _, _/ /_/ / /_/ / /_/ / /     
/_/ |_|\____/\____/\__/   /_/ |_|\__,_/\__,_/\__,_/_/      
    """ + Fore.WHITE + "    >> Root-Radar: Industry-Grade PrivEsc Scanner <<\n")

def main():
    banner()
    parser = argparse.ArgumentParser(description="Root-Radar: Privilege Escalation Enumeration Tool")
    parser.add_argument("--json", help="Export output to JSON file", metavar="FILE")
    parser.add_argument("--html", help="Export output to HTML file", metavar="FILE")
    parser.add_argument("--quick", action="store_true", help="Run only quick checks (skip thorough searches)")
    
    args = parser.parse_args()

    system = platform.system()
    auditor = None

    print(Fore.YELLOW + f"[*] Detect OS: {system}")

    if system == "Windows":
        print(Fore.YELLOW + "[*] Initializing Windows Auditor...")
        auditor = WindowsAuditor()
    elif system == "Linux":
        print(Fore.YELLOW + "[*] Initializing Linux Auditor...")
        auditor = LinuxAuditor()
    else:
        print(Fore.RED + "[!] Unsupported Operating System.")
        sys.exit(1)

    print(Fore.GREEN + "[*] Starting Enumeration... Please wait.")
    
    try:
        auditor.run_all()
    except KeyboardInterrupt:
        print(Fore.RED + "\n[!] Scan interrupted by user.")
        sys.exit(0)
    except Exception as e:
        print(Fore.RED + f"\n[!] Unexpected error: {e}")
        import traceback
        traceback.print_exc()

    # Generate Reports
    results = auditor.get_results()
    reporter = Reporter(results)
    
    reporter.print_console()

    if args.json:
        reporter.export_json(args.json)
    
    if args.html:
        reporter.export_html(args.html)

if __name__ == "__main__":
    main()
