import csv
import io
import json
import logging
import re
import textwrap
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response

from app.api.dependencies import get_local_image_ids, get_local_store
from app.schemas.scans import VulnerabilityFinding
from app.services.vulnerability_data import (
    SEVERITY_ORDER,
    latest_vulnerability_findings,
)
from app.storage.local_store import LocalStore, LocalStoreError


logger = logging.getLogger(__name__)
report_router = APIRouter(prefix="/api/v1/reports")
_REPORT_FORMATS = {"csv", "json", "pdf"}
_REPORT_FIELDS = [
    "cve_id",
    "title",
    "severity",
    "package_name",
    "installed_version",
    "fixed_version",
    "cvss_score",
    "image_id",
    "target",
    "description",
    "references",
    "scan_id",
]


@report_router.get("/{report_format}")
def export_vulnerabilities(
    report_format: str,
    severity: str | None = Query(default=None, max_length=20),
    search: str | None = Query(default=None, max_length=200),
    current_image_ids: set[str] = Depends(get_local_image_ids),
    local_store: LocalStore = Depends(get_local_store),
) -> Response:
    normalized_format = report_format.lower()
    if normalized_format not in _REPORT_FORMATS:
        raise HTTPException(status_code=404, detail="Report format was not found.")
    normalized_severity = severity.upper() if severity else None
    if normalized_severity and normalized_severity not in SEVERITY_ORDER:
        raise HTTPException(status_code=422, detail="Unsupported severity filter.")

    try:
        findings = latest_vulnerability_findings(
            local_store.read_state(),
            current_image_ids,
        )
    except (LocalStoreError, ValueError) as error:
        logger.exception("Could not read persisted vulnerability findings for report")
        raise HTTPException(
            status_code=500,
            detail="Stored vulnerability data could not be read.",
        ) from error
    if normalized_severity:
        findings = [
            finding
            for finding in findings
            if finding.severity.upper() == normalized_severity
        ]
    if search:
        needle = search.casefold()
        findings = [
            finding
            for finding in findings
            if needle
            in " ".join(
                (
                    finding.cve_id,
                    finding.title,
                    finding.package_name,
                    finding.image_id,
                    finding.target,
                    finding.description,
                )
            ).casefold()
        ]

    generated_at = datetime.now(timezone.utc)
    filename_date = generated_at.strftime("%Y%m%dT%H%M%SZ")
    if normalized_format == "csv":
        body = _csv_report(findings)
        media_type = "text/csv; charset=utf-8"
        filename = f"dockbastion-vulnerabilities-{filename_date}.csv"
    elif normalized_format == "json":
        body = json.dumps(
            {
                "generated_at": generated_at.isoformat(),
                "total_findings": len(findings),
                "findings": [
                    finding.model_dump(mode="json") for finding in findings
                ],
            },
            ensure_ascii=False,
            indent=2,
        )
        media_type = "application/json"
        filename = f"dockbastion-vulnerabilities-{filename_date}.json"
    else:
        body = _pdf_report(findings, generated_at)
        media_type = "application/pdf"
        filename = f"dockbastion-security-report-{filename_date}.pdf"

    return Response(
        content=body,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _csv_report(findings: list[VulnerabilityFinding]) -> str:
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=_REPORT_FIELDS, lineterminator="\r\n")
    writer.writeheader()
    for finding in findings:
        row: dict[str, Any] = finding.model_dump(mode="json")
        row["references"] = " | ".join(finding.references)
        writer.writerow(
            {
                field: _spreadsheet_safe(str(row[field] or ""))
                for field in _REPORT_FIELDS
            }
        )
    return output.getvalue()


def _spreadsheet_safe(value: str) -> str:
    if value.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
        return f"'{value}"
    return value


def _pdf_report(
    findings: list[VulnerabilityFinding],
    generated_at: datetime,
) -> bytes:
    severity_counts: dict[str, int] = {}
    for finding in findings:
        severity = finding.severity.upper()
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

    lines = [
        "DockBastion - Container Image Security Report",
        f"Generated: {generated_at.isoformat()}",
        f"Current vulnerability findings: {len(findings)}",
        "Severity: "
        + (
            ", ".join(
                f"{severity} {count}"
                for severity, count in sorted(severity_counts.items())
            )
            or "No findings"
        ),
        "Results include findings from the latest successful scan for each image.",
        "",
    ]
    for index, finding in enumerate(findings, start=1):
        lines.extend(
            [
                f"{index}. {finding.cve_id} [{finding.severity.upper()}]"
                + (
                    f" - CVSS {finding.cvss_score:.1f}"
                    if finding.cvss_score is not None
                    else ""
                ),
                f"   Image: {finding.image_id}",
                f"   Package: {finding.package_name} {finding.installed_version}"
                + (f" (fixed: {finding.fixed_version})" if finding.fixed_version else ""),
                f"   Scan: {finding.scan_id}",
                f"   Target: {finding.target or 'Not specified'}",
                f"   Title: {finding.title or 'Not specified'}",
            ]
        )
        if finding.description:
            lines.append("   Description:")
            lines.extend(_wrap_pdf_text(finding.description, prefix="     "))
        if finding.references:
            lines.append("   References:")
            for reference in finding.references:
                lines.extend(_wrap_pdf_text(reference, prefix="     "))
        lines.append("")

    page_lines = [lines[index : index + 54] for index in range(0, len(lines), 54)]
    objects: list[bytes] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    page_references = []
    for page_index, page in enumerate(page_lines):
        content_id = 4 + page_index * 2
        page_id = content_id + 1
        page_references.append(f"{page_id} 0 R")
        commands = ["BT", "/F1 9 Tf", "50 750 Td", "12 TL"]
        for line in page:
            commands.append(f"({_pdf_escape(line)}) Tj")
            commands.append("T*")
        commands.append("ET")
        content = "\n".join(commands).encode("ascii")
        objects.extend(
            [
                (
                    f"<< /Length {len(content)} >>\nstream\n".encode("ascii")
                    + content
                    + b"\nendstream"
                ),
                (
                    f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                    f"/Resources << /Font << /F1 3 0 R >> >> "
                    f"/Contents {content_id} 0 R >>"
                ).encode("ascii"),
            ]
        )
    objects[1] = (
        f"<< /Type /Pages /Kids [{' '.join(page_references)}] "
        f"/Count {len(page_references)} >>"
    ).encode("ascii")

    pdf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    object_offsets = [0]
    for object_id, body in enumerate(objects, start=1):
        object_offsets.append(len(pdf))
        pdf.extend(f"{object_id} 0 obj\n".encode("ascii"))
        pdf.extend(body)
        pdf.extend(b"\nendobj\n")
    xref_offset = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for offset in object_offsets[1:]:
        pdf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    pdf.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(pdf)


def _wrap_pdf_text(value: str, prefix: str = "") -> list[str]:
    normalized = re.sub(r"\s+", " ", value).strip()
    wrapped = textwrap.wrap(
        normalized,
        width=max(20, 100 - len(prefix)),
        break_long_words=True,
        break_on_hyphens=False,
    )
    return [f"{prefix}{line}" for line in wrapped] or [prefix]


def _pdf_escape(value: str) -> str:
    ascii_value = "".join(
        character if character >= " " else " "
        for character in value.encode("ascii", "replace").decode("ascii")
    )
    return ascii_value.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
