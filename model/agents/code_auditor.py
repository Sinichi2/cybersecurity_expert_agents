"""
Code Auditor Agent
Performs security-focused source code review for common vulnerabilities:
injection flaws, insecure cryptography, hardcoded secrets, etc.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List

from graph.state import CyberSecState
from .base_agent import get_kimi_llm, run_tool_calling_agent
from .system_analyst import _parse_findings

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are a Security Code Reviewer specialising in application security.

Your code audit methodology:
1. Identify injection vulnerabilities (SQL, OS command, LDAP, XPath, template)
2. Insecure cryptography (weak algorithms, hardcoded keys, improper IV/salt)
3. Authentication and session management flaws
4. Authorisation bypasses and privilege escalation paths
5. Sensitive data exposure (secrets in code, logging, error messages)
6. Dependency vulnerabilities (outdated packages with known CVEs)
7. Race conditions and concurrency issues
8. Insecure deserialization
9. Unsafe reflection and dynamic code execution
10. Path traversal and arbitrary file read/write

For each finding, you MUST specify:
- The exact file name and line number (if available)
- The vulnerable code snippet
- A safe, fixed version of the code
- The CWE identifier

Return JSON:
{
  "findings": [
    {
      "title": "CWE-89: SQL Injection in user login function",
      "description": "User input directly concatenated into SQL query without parameterisation",
      "severity": "critical",
      "location": "src/auth/login.py:42",
      "evidence": "query = f'SELECT * FROM users WHERE username = {username}'",
      "recommendation": "Use parameterised queries: cursor.execute('SELECT * FROM users WHERE username = %s', (username,))",
      "references": ["https://cwe.mitre.org/data/definitions/89.html"],
      "cwe": "CWE-89",
      "vulnerable_code": "query = f'SELECT * FROM users WHERE username = {username}'",
      "fixed_code": "cursor.execute('SELECT * FROM users WHERE username = %s', (username,))",
      "language": "python"
    }
  ],
  "languages_detected": ["python", "javascript"],
  "dependency_issues": [
    {"package": "requests==2.18.0", "cve": "CVE-2018-18074", "fix": "Upgrade to 2.20+"}
  ],
  "secure_coding_score": 45
}"""


def build_code_auditor_node(tools: List[Any]) -> Any:
    llm = get_kimi_llm(temperature=0.1)

    async def code_auditor_node(state: CyberSecState) -> Dict[str, Any]:
        query = state["query"]
        target = state.get("target", query)
        logger.info("[CodeAuditor] Auditing: %s", target[:60])

        user_msg = (
            f"Code / target to audit: {query}\n"
            f"Location/path: {target}\n\n"
            "Perform a thorough security code review. "
            "Identify all vulnerabilities with exact file:line references where possible. "
            "Provide fixed code for each finding."
        )

        raw = await run_tool_calling_agent(llm, tools, SYSTEM_PROMPT, user_msg)
        findings = _parse_findings(raw, "code_auditor")
        logger.info("[CodeAuditor] Found %d code issues", len(findings))

        return {
            "findings": findings,
            "completed_specialists": ["code_auditor"],
        }

    return code_auditor_node
