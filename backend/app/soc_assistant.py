"""
AI SOC assistant backed by Groq API.
Falls back to deterministic guidance if API key is missing/unavailable.
"""
import json
import os
from typing import Dict, List, Tuple

import requests

from .models.schemas import SOCExplanationRequest, SOCExplanationResponse


class SOCAssistantService:
    def __init__(self):
        self.api_key = os.getenv("GROQ_API_KEY")
        self.base_url = os.getenv("GROQ_API_URL", "https://api.groq.com/openai/v1/chat/completions")
        self.model = os.getenv("GROQ_MODEL", "llama-3.1-8b-instant")

    def explain_alert(self, req: SOCExplanationRequest) -> SOCExplanationResponse:
        if not self.api_key:
            return self._fallback(req)

        prompt = (
            "You are a SOC analyst assistant explaining security events to non-experts. Return strict JSON with keys: "
            "summary, likely_cause, mitigation_steps(array of 3-5 short strings), containment_priority. "
            "Use very simple words and short sentences. Avoid jargon. "
            "Summary must explain what this attack type means in plain language. "
            "Likely_cause must explain why this usually happens. "
            "Mitigation steps must be practical, easy actions a normal team can follow. "
            "Response must be specific to the provided attack type and description. "
            f"Attack type: {req.attack_type}. Severity: {req.severity_level}. "
            f"Source IP: {req.source_ip}. Description: {req.description}. "
            f"Current recommendation: {req.recommended_action}."
        )
        payload = {
            "model": self.model,
            "temperature": 0.2,
            "messages": [
                {"role": "system", "content": "You produce concise SOC incident guidance in JSON only."},
                {"role": "user", "content": prompt},
            ],
        }
        try:
            response = requests.post(
                self.base_url,
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                },
                json=payload,
                timeout=15,
            )
            response.raise_for_status()
            content = response.json()["choices"][0]["message"]["content"]
            parsed = self._safe_parse_json(content)
            if parsed:
                return SOCExplanationResponse(**parsed)
        except Exception:
            pass

        return self._fallback(req)

    def _safe_parse_json(self, content: str) -> Dict:
        try:
            return json.loads(content)
        except json.JSONDecodeError:
            start = content.find("{")
            end = content.rfind("}")
            if start != -1 and end != -1 and end > start:
                return json.loads(content[start : end + 1])
        return {}

    def _attack_profile(self, attack_type: str, description: str) -> Tuple[str, List[str]]:
        attack = (attack_type or "").lower()
        desc = (description or "").lower()

        if "sql" in attack or "injection" in attack and "sql" in desc:
            return (
                "Someone tried to trick the database by sending harmful query text in app inputs.",
                [
                    "Block this IP address for now and watch if it comes back.",
                    "Use safe database queries (parameterized queries) in the affected API.",
                    "Check database logs for unusual read, edit, or delete actions.",
                    "If anything suspicious is found, change database passwords immediately.",
                ],
            )
        if "xss" in attack or "cross-site scripting" in attack:
            return (
                "Someone tried to inject script code so it runs in other users' browsers.",
                [
                    "Clean and encode user input before showing it on pages.",
                    "Turn on a strict browser security policy (CSP).",
                    "Block requests that contain script payload patterns.",
                    "Check if any user sessions or tokens were stolen.",
                ],
            )
        if "command injection" in attack:
            return (
                "Someone tried to run system commands through your app input fields.",
                [
                    "Stop using shell commands directly with user input.",
                    "Block dangerous command characters and payload patterns.",
                    "Check server process logs for unknown command execution.",
                    "If unknown commands ran, isolate that server from the network.",
                ],
            )
        if "directory traversal" in attack:
            return (
                "Someone tried to access private files by changing file paths like '../'.",
                [
                    "Allow only known safe file paths in the app.",
                    "Block path tricks like '../' and encoded versions.",
                    "Check file access logs for attempts to open sensitive files.",
                    "Tighten file permissions so critical files are not readable.",
                ],
            )
        if "brute force" in attack or "password spraying" in attack or "credential stuffing" in attack:
            return (
                "This looks like repeated login attempts to guess or reuse passwords.",
                [
                    "Temporarily block the source IP and add login rate limits.",
                    "Force MFA and temporary lockout for targeted accounts.",
                    "Check if there was any successful login after many failures.",
                    "Reset passwords for affected users and monitor closely.",
                ],
            )
        if "port scanning" in attack:
            return (
                "Someone is checking many ports to find open services to attack.",
                [
                    "Block this IP and increase firewall logging for similar scans.",
                    "Close ports and services that are not needed.",
                    "Add scan detection rules in IDS/IPS tools.",
                    "Watch for follow-up attack attempts from related IPs.",
                ],
            )
        if "privilege escalation" in attack:
            return (
                "A user or process may have gained higher access than it should have.",
                [
                    "Remove elevated access from affected accounts right away.",
                    "Review permission-change logs for suspicious admin actions.",
                    "Require extra verification for admin-level tasks.",
                    "Contain impacted accounts/devices until review is complete.",
                ],
            )

        return (
            "Suspicious behavior was detected that may indicate an attack attempt.",
            [
                "Temporarily limit or block this source while you investigate.",
                "Check nearby logs to understand what happened before and after.",
                "Apply basic hardening: MFA, input checks, and stricter access rules.",
                "Escalate to security response if this repeats or spreads.",
            ],
        )

    def _fallback(self, req: SOCExplanationRequest) -> SOCExplanationResponse:
        likely_cause, mitigation_steps = self._attack_profile(req.attack_type, req.description)
        priority_map = {
            "Critical": "Immediate Containment",
            "High": "Urgent Investigation",
            "Medium": "Priority Monitoring",
            "Low": "Routine Triage",
        }
        return SOCExplanationResponse(
            summary=f"{req.attack_type} detected from {req.source_ip}. This means someone may be trying to abuse your system in this specific way.",
            likely_cause=likely_cause,
            mitigation_steps=mitigation_steps,
            containment_priority=priority_map.get(req.severity_level, "Routine Triage"),
        )
