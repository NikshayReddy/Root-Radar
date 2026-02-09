import platform
import json
import os
import datetime

class AuditResult:
    def __init__(self, check_name, status, details, severity="INFO"):
        self.check_name = check_name
        self.status = status
        self.details = details
        self.severity = severity  # INFO, LOW, MEDIUM, HIGH, CRITICAL
        self.timestamp = datetime.datetime.now().isoformat()

    def to_dict(self):
        return {
            "check_name": self.check_name,
            "status": self.status,
            "details": self.details,
            "severity": self.severity,
            "timestamp": self.timestamp
        }

class BaseAuditor:
    def __init__(self):
        self.results = []
        self.os_type = platform.system()

    def add_result(self, check_name, status, details, severity="INFO"):
        result = AuditResult(check_name, status, details, severity)
        self.results.append(result)
        return result

    def run_all(self):
        raise NotImplementedError("Subclasses must implement run_all")

    def get_results(self):
        return [r.to_dict() for r in self.results]
