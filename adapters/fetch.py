"""Download and cache raw upstream datasets into data/raw/."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Iterable
import requests

log = logging.getLogger(__name__)

RAW_DIR = Path("data/raw")
USER_AGENT = "MitreKnowledgeGraph/0.2 (+https://github.com/Hermes-Etas/MitreKnowledgeGraph)"

DOWNLOAD_TARGETS: dict[str, tuple[str, str]] = {
    # MITRE ATT&CK v20.1 (STIX 2.1)
    "attack_enterprise": (
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v20.1/enterprise-attack/enterprise-attack-20.1.json",
        "mitre_attack/enterprise-attack-20.1.json",
    ),
    "attack_ics": (
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v20.1/ics-attack/ics-attack-20.1.json",
        "mitre_attack/ics-attack-20.1.json",
    ),
    "attack_mobile": (
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/v20.1/mobile-attack/mobile-attack-20.1.json",
        "mitre_attack/mobile-attack-20.1.json",
    ),
    # MITRE D3FEND v1.6.0
    "d3fend_ontology": (
        "https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend.json",
        "mitre_d3fend/d3fend-1.6.0.json",
    ),
    "d3fend_mappings": (
        "https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend-full-mappings.json",
        "mitre_d3fend/d3fend-full-mappings-1.6.0.json",
    ),
    # MITRE EMB3D (STIX 2.1)
    "emb3d_stix": (
        "https://raw.githubusercontent.com/mitre/emb3d/main/assets/emb3d-stix-2.1.json",
        "mitre_emb3d/emb3d-stix-2.1.json",
    ),
    # OWASP ASVS 5.0.0 & 4.0.3 + Cross-version & CWE mappings
    "asvs_5_flat": (
        "https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0_release/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json",
        "owasp_asvs/asvs-5.0.0-flat.json",
    ),
    "asvs_4_flat": (
        "https://raw.githubusercontent.com/OWASP/ASVS/master/4.0/docs_en/OWASP%20Application%20Security%20Verification%20Standard%204.0.3-en.flat.json",
        "owasp_asvs/asvs-4.0.3-flat.json",
    ),
    "asvs_map_403_to_500": (
        "https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0_release/5.0/mappings/mapping_v4.0.3_to_v5.0.0.yml",
        "owasp_asvs/mapping_v4.0.3_to_v5.0.0.yml",
    ),
    "asvs_map_5be_to_500": (
        "https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0_release/5.0/mappings/mapping_v5.0.be_to_v5.0.0.yml",
        "owasp_asvs/mapping_v5.0.be_to_v5.0.0.yml",
    ),
    "asvs_map_5be_cwe": (
        "https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0_release/5.0/mappings/v5.0.be_cwe_mapping.json",
        "owasp_asvs/v5.0.be_cwe_mapping.json",
    ),
    # MITRE CWE & CAPEC
    "cwe_xml_zip": (
        "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip",
        "mitre_cwe/cwec_latest.xml.zip",
    ),
    "capec_xml": (
        "https://capec.mitre.org/data/xml/capec_latest.xml",
        "mitre_capec/capec_latest.xml",
    ),
    # MITRE CTID Mappings Explorer (NIST SP 800-53 Rev 5 <-> ATT&CK)
    "ctid_nist_800_53": (
        "https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/main/mappings/nist_800_53/attack-16.1/nist_800_53-rev5/enterprise/nist_800_53-rev5_attack-16.1-enterprise.json",
        "ctid/nist_800_53-rev5_attack-16.1-enterprise.json",
    ),
    # Community reference crosswalks (NIST 800-82 / IEC 62443 / ATT&CK ICS)
    "ot_sec_62443_nist80082": (
        "https://raw.githubusercontent.com/dawuds/OT-Security/main/cross-references/iec62443-to-nist80082.json",
        "crosswalks/iec62443-to-nist80082.json",
    ),
    "ot_sec_mitre_controls": (
        "https://raw.githubusercontent.com/dawuds/OT-Security/main/cross-references/mitre-to-controls.json",
        "crosswalks/mitre-to-controls.json",
    ),
}


def fetch_all(
    raw_dir: Path = RAW_DIR,
    keys: Iterable[str] | None = None,
    force: bool = False,
) -> dict[str, Path]:
    """Download all (or selected) upstream datasets into raw_dir."""
    selected = list(keys) if keys is not None else list(DOWNLOAD_TARGETS.keys())
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    paths: dict[str, Path] = {}

    for key in selected:
        url, rel_path = DOWNLOAD_TARGETS[key]
        dest = raw_dir / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists() and dest.stat().st_size > 0 and not force:
            log.info("Cached: %s -> %s (%d bytes)", key, dest, dest.stat().st_size)
            paths[key] = dest
            continue

        log.info("Downloading %s from %s ...", key, url)
        resp = session.get(url, stream=True, timeout=60)
        resp.raise_for_status()
        tmp = dest.with_suffix(dest.suffix + ".part")
        with tmp.open("wb") as f:
            for chunk in resp.iter_content(chunk_size=1024 * 256):
                if chunk:
                    f.write(chunk)
        tmp.replace(dest)
        log.info("Saved %s (%d bytes)", dest, dest.stat().st_size)
        paths[key] = dest

    return paths


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    fetch_all()
