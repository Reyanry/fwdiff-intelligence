
"""
Local AI analysis using Ollama.

Adds AI-generated explanations to existing FWDiff evidence.
The original security findings are preserved.
"""

import copy
import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


DEFAULT_MODEL = "qwen2.5:3b"
DEFAULT_URL = "http://localhost:11434"


def analyze_with_ollama(
    report: dict,
    model: str = DEFAULT_MODEL,
    base_url: str = DEFAULT_URL,
) -> dict:
    """Add local AI explanations to an existing evidence report."""

    result = copy.deepcopy(report)
    findings = result.get("findings", [])

    if not findings:
        result["ai_assessment"] = {
            "provider": "ollama",
            "model": model,
            "status": "completed",
            "overall_assessment": (
                "No security findings were available to analyze."
            ),
        }
        return result

    evidence = []

    for index, finding in enumerate(findings):
        evidence.append({
            "index": index,
            "rule_id": finding.get("rule_id"),
            "type": finding.get("type"),
            "severity": finding.get("severity"),
            "path": finding.get("path"),
            "line": finding.get("line"),
            "evidence_excerpt": finding.get("evidence_excerpt"),
            "existing_explanation": finding.get("explanation"),
        })

    prompt = f"""
You are a firmware security analyst.

Analyze ONLY the supplied FWDiff findings.

Rules:
- Treat the supplied evidence as the only confirmed facts.
- Never invent vulnerabilities, file contents, or attack paths.
- A detected indicator is not proof of exploitation.
- Explain the possible security impact.
- Give practical recommendations.
- If evidence is insufficient, explicitly say so.
- Preserve every finding index exactly.
- Do not repeat or reconstruct secret values.
- Return valid JSON only.

Required JSON structure:
{{
  "overall_assessment": "Short assessment based only on the evidence",
  "findings": [
    {{
      "index": 0,
      "explanation": "AI-generated explanation",
      "recommendation": "AI-generated recommendation"
    }}
  ]
}}

FWDiff evidence:
{json.dumps(evidence, indent=2)}
"""

    payload = {
        "model": model,
        "messages": [
            {
                "role": "user",
                "content": prompt,
            }
        ],
        "stream": False,
        "format": "json",
        "options": {
            "temperature": 0.2,
        },
    }

    request = Request(
        f"{base_url.rstrip('/')}/api/chat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urlopen(request, timeout=180) as response:
            api_result = json.loads(response.read().decode("utf-8"))

    except (HTTPError, URLError, TimeoutError, OSError) as error:
        raise RuntimeError(
            f"Could not communicate with Ollama: {error}"
        ) from error

    try:
        content = api_result["message"]["content"]
        ai_result = json.loads(content)

    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(
            "Ollama returned an invalid AI analysis response."
        ) from error

    if not isinstance(ai_result, dict):
        raise ValueError("AI analysis must be a JSON object.")

    overall_assessment = ai_result.get("overall_assessment")

    if not isinstance(overall_assessment, str) or not overall_assessment.strip():
        raise ValueError(
            "AI overall assessment must be a non-empty string."
        )

    ai_findings = ai_result.get("findings")

    if not isinstance(ai_findings, list):
        raise ValueError("AI findings must be a JSON list.")

    seen_indices = set()

    for ai_finding in ai_findings:
        if not isinstance(ai_finding, dict):
            continue

        index = ai_finding.get("index")

        if not isinstance(index, int) or isinstance(index, bool):
            continue

        if not 0 <= index < len(findings):
            continue

        if index in seen_indices:
            continue

        explanation = ai_finding.get("explanation")
        recommendation = ai_finding.get("recommendation")

        if not isinstance(explanation, str) or not explanation.strip():
            continue

        if not isinstance(recommendation, str) or not recommendation.strip():
            continue

        seen_indices.add(index)

        findings[index]["ai_explanation"] = explanation.strip()
        findings[index]["ai_recommendation"] = recommendation.strip()

    result["ai_assessment"] = {
        "provider": "ollama",
        "model": model,
        "status": "completed",
        "overall_assessment": overall_assessment.strip(),
    }

    return result
