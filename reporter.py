import json
import os
from colorama import Fore, Style, init

init(autoreset=True)

class Reporter:
    def __init__(self, results):
        self.results = results

    def print_console(self):
        print(Fore.CYAN + "\n" + "="*60)
        print(Fore.CYAN + f"{'AUDIT REPORT':^60}")
        print(Fore.CYAN + "="*60 + "\n")

        for r in self.results:
            color = Fore.WHITE
            if r['severity'] == "CRITICAL": color = Fore.RED + Style.BRIGHT
            elif r['severity'] == "HIGH": color = Fore.RED
            elif r['severity'] == "MEDIUM": color = Fore.YELLOW
            elif r['severity'] == "LOW": color = Fore.GREEN
            elif r['severity'] == "INFO": color = Fore.BLUE

            print(f"{color}[{r['severity']}] {r['check_name']}: {r['status']}")
            if r['details']:
                # Indent details
                details = str(r['details']).replace('\n', '\n    ')
                print(f"    {details}")
            print("-" * 60)

    def export_json(self, filename="audit_report.json"):
        with open(filename, 'w') as f:
            json.dump(self.results, f, indent=4)
        print(Fore.GREEN + f"\n[+] Report exported to {filename}")

    def export_html(self, filename="audit_report.html"):
        html = f"""
        <html>
        <head>
            <title>Root-Radar Audit Report</title>
            <style>
                body {{ font-family: monospace; background: #1e1e1e; color: #d4d4d4; padding: 20px; }}
                .result {{ border: 1px solid #444; margin: 10px 0; padding: 10px; border-radius: 5px; }}
                .CRITICAL {{ border-left: 5px solid #ff0000; }}
                .HIGH {{ border-left: 5px solid #ff4444; }}
                .MEDIUM {{ border-left: 5px solid #ffbb00; }}
                .LOW {{ border-left: 5px solid #00ff00; }}
                .INFO {{ border-left: 5px solid #0088ff; }}
                h2 {{ color: #ffffff; }}
                pre {{ white-space: pre-wrap; }}
            </style>
        </head>
        <body>
            <h1>Root-Radar Scan Report</h1>
            <p>Generated: {self.results[0]['timestamp'] if self.results else 'N/A'}</p>
        """
        for r in self.results:
            html += f"""
            <div class="result {r['severity']}">
                <h3>[{r['severity']}] {r['check_name']} - {r['status']}</h3>
                <pre>{r['details']}</pre>
            </div>
            """
        html += "</body></html>"
        
        with open(filename, 'w') as f:
            f.write(html)
        print(Fore.GREEN + f"[+] HTML Report exported to {filename}")
