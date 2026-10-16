"""CloudSentinel IAM Policy Analyzer."""

from .analyzer import PolicyValidationError, analyze_policy, validate_policy
from .models import Finding, ScanResult

__all__ = ["Finding", "PolicyValidationError", "ScanResult", "analyze_policy", "validate_policy"]

__version__ = "1.0.0"
