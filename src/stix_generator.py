"""STIX 2.1 threat intelligence bundle generator for validated hunt findings."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from stix2 import AttackPattern, Bundle, Identity, Indicator, Relationship, Report


def create_stix_bundle(
    hunt_findings: list[dict[str, Any]],
    output_path: str | Path | None = None,
    bundle_name: str = "SOC AI-Assisted Threat Hunt Intelligence Bundle",
) -> Bundle:
    """Serialize validated malicious hunt findings into a STIX 2.1 Bundle with MITRE mappings."""
    soc_identity = Identity(
        name="SOC AI Threat Hunting Team",
        identity_class="organization",
        description="Human-supervised Gemini AI threat hunting pipeline backed by Sysmon and Splunk.",
    )

    indicators: list[Indicator] = []
    attack_patterns: dict[str, AttackPattern] = {}
    relationships: list[Relationship] = []
    now_utc = datetime.now(timezone.utc)

    for finding in hunt_findings:
        if str(finding.get("verdict", "")).upper() != "MALICIOUS":
            continue

        technique_id = str(finding.get("attack_technique", "T1059.001"))
        technique_name = str(finding.get("technique_name") or technique_id)
        pattern_body = str(finding.get("stix_pattern", "")).strip()
        if not pattern_body:
            continue
        if not pattern_body.startswith("["):
            pattern_body = f"[{pattern_body}]"

        indicator = Indicator(
            name=f"Hunt Finding ({technique_id}): {str(finding.get('description', ''))[:64]}",
            description=str(finding.get("description", "")),
            pattern=pattern_body,
            pattern_type="stix",
            valid_from=now_utc,
            labels=["malicious-activity", "ai-validated-hunt"],
            created_by_ref=soc_identity.id,
            external_references=[
                {
                    "source_name": "mitre-attack",
                    "external_id": technique_id,
                    "url": f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/",
                }
            ],
        )
        indicators.append(indicator)

        if technique_id not in attack_patterns:
            attack_patterns[technique_id] = AttackPattern(
                name=f"{technique_id} - {technique_name}",
                created_by_ref=soc_identity.id,
                external_references=[
                    {
                        "source_name": "mitre-attack",
                        "external_id": technique_id,
                        "url": f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/",
                    }
                ],
            )

        relationships.append(
            Relationship(
                source_ref=indicator.id,
                target_ref=attack_patterns[technique_id].id,
                relationship_type="indicates",
                created_by_ref=soc_identity.id,
                description=f"Validated telemetry indicator maps to MITRE ATT&CK {technique_id}.",
            )
        )

    object_refs = [obj.id for obj in (indicators + list(attack_patterns.values()) + relationships)]
    report = Report(
        name=bundle_name,
        description=(
            f"Validated STIX 2.1 intelligence package covering {len(indicators)} confirmed indicators "
            f"across {len(attack_patterns)} MITRE ATT&CK techniques."
        ),
        published=now_utc,
        report_types=["threat-report", "indicator"],
        created_by_ref=soc_identity.id,
        object_refs=object_refs if object_refs else [soc_identity.id],
    )

    bundle = Bundle(
        objects=[soc_identity, report] + indicators + list(attack_patterns.values()) + relationships
    )

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(bundle.serialize(pretty=True), encoding="utf-8")

    return bundle
