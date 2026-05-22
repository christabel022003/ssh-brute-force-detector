"""Multi-format report generator: JSON, Markdown, Excel, and HTML."""

import json
import logging
from pathlib import Path
from datetime import datetime
from typing import Optional

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter

logger = logging.getLogger(__name__)


SEVERITY_TAG = {
    'CRITICAL': '[CRITICAL]',
    'HIGH':     '[HIGH]    ',
    'MEDIUM':   '[MEDIUM]  ',
    'LOW':      '[LOW]     ',
}

SEVERITY_COLORS = {
    'CRITICAL': 'FFC7CE',
    'HIGH':     'FFD966',
    'MEDIUM':   'FFF2CC',
    'LOW':      'E2EFDA',
}

SEVERITY_FONT_COLORS = {
    'CRITICAL': '9C0006',
    'HIGH':     '9C5700',
    'MEDIUM':   '7F6000',
    'LOW':      '375623',
}


class ReportGenerator:
    """Generates reports in JSON, Markdown, Excel, and HTML formats."""

    def __init__(self, output_dir: Optional[Path] = None):
        if output_dir is None:
            output_dir = Path("output")
        self.output_dir = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def _generate_timestamp(self) -> str:
        return datetime.now().strftime("%Y%m%d_%H%M%S")

    def _alert_to_dict(self, alert, enrichment=None) -> dict:
        result = {
            'source_ip': alert.source_ip,
            'severity': alert.severity.value,
            'severity_upgraded': alert.severity_upgraded,
            'attempt_count': alert.attempt_count,
            'first_seen': alert.first_seen.isoformat(),
            'last_seen': alert.last_seen.isoformat(),
            'duration_seconds': alert.duration_seconds(),
            'targeted_users': sorted(list(alert.targeted_users)),
            'has_critical_target': alert.has_critical_target,
            'attack_type': alert.attack_type,
            'mitre_technique': alert.mitre_technique,
            'context_factors': alert.context_factors,
        }

        if enrichment and not enrichment.error:
            result['enrichment'] = {
                'abuse_score': enrichment.abuse_score,
                'country_code': enrichment.country_code,
                'isp': enrichment.isp,
                'domain': enrichment.domain,
                'usage_type': enrichment.usage_type,
                'is_tor': enrichment.is_tor,
                'total_reports': enrichment.total_reports,
                'last_reported_at': enrichment.last_reported_at,
            }
        else:
            result['enrichment'] = None
            if enrichment and enrichment.error:
                result['enrichment_error'] = enrichment.error

        return result

    def generate_json(self, alerts, enrichments, metadata=None) -> Path:
        """Generate machine-readable JSON report."""
        timestamp = self._generate_timestamp()
        output_path = self.output_dir / f"brute_force_report_{timestamp}.json"

        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        for alert in alerts:
            severity_counts[alert.severity.value] += 1

        report = {
            'metadata': {
                'generated_at': datetime.now().isoformat(),
                'tool': 'SSH Brute Force Detector',
                'version': '2.0',
                'total_alerts': len(alerts),
                'severity_counts': severity_counts,
                **(metadata or {})
            },
            'alerts': [
                self._alert_to_dict(alert, enrichments.get(alert.source_ip))
                for alert in alerts
            ]
        }

        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False, default=str)

        logger.info(f"JSON report saved: {output_path}")
        return output_path

    def generate_markdown(self, alerts, enrichments, metadata=None) -> Path:
        """Generate human-readable Markdown report."""
        timestamp = self._generate_timestamp()
        output_path = self.output_dir / f"brute_force_report_{timestamp}.md"

        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        upgraded_count = 0
        for alert in alerts:
            severity_counts[alert.severity.value] += 1
            if alert.severity_upgraded:
                upgraded_count += 1

        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        sorted_alerts = sorted(
            alerts,
            key=lambda a: (severity_order[a.severity.value], -a.attempt_count)
        )

        lines = []
        now = datetime.now()
        lines.append("# SSH Brute Force Detection Report")
        lines.append("")
        lines.append(f"**Generated:** {now.strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"**Tool:** SSH Brute Force Detector v2.0")
        if metadata and metadata.get('source_log'):
            lines.append(f"**Source:** `{metadata['source_log']}`")
        lines.append("")
        lines.append("---")
        lines.append("")
        lines.append("## Executive Summary")
        lines.append("")
        lines.append(f"Detected **{len(alerts)} brute force attack attempts**.")
        if upgraded_count > 0:
            lines.append(f"Context-aware analysis upgraded **{upgraded_count} alerts**.")
        lines.append("")
        lines.append("| Severity | Count |")
        lines.append("|----------|-------|")
        for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            lines.append(f"| **{sev}** | {severity_counts[sev]} |")
        lines.append("")
        lines.append("---")
        lines.append("")
        lines.append("## Alert Details")
        lines.append("")

        for idx, alert in enumerate(sorted_alerts, 1):
            enrichment = enrichments.get(alert.source_ip)
            upgrade_badge = " — **>> UPGRADED**" if alert.severity_upgraded else ""
            lines.append(f"### {idx}. [{alert.severity.value}] "
                         f"`{alert.source_ip}`{upgrade_badge}")
            lines.append("")
            lines.append(f"- **Attempts:** {alert.attempt_count}")
            lines.append(f"- **Duration:** {alert.duration_seconds():.0f} seconds")
            lines.append(f"- **First seen:** {alert.first_seen.strftime('%Y-%m-%d %H:%M:%S')}")
            lines.append(f"- **Last seen:** {alert.last_seen.strftime('%Y-%m-%d %H:%M:%S')}")
            lines.append(f"- **MITRE ATT&CK:** [{alert.mitre_technique}]"
                         f"(https://attack.mitre.org/techniques/"
                         f"{alert.mitre_technique.replace('.', '/')}/)")
            lines.append("")
            users = sorted(alert.targeted_users)
            users_str = ', '.join(f"`{u}`" for u in users)
            lines.append(f"**Targeted Users:** {users_str}")
            if alert.has_critical_target:
                lines.append("")
                lines.append("> **[!] Critical accounts targeted**")
            lines.append("")

            if enrichment and not enrichment.error:
                lines.append("**Threat Intelligence:**")
                lines.append("")
                lines.append(f"- Abuse Score: {enrichment.abuse_score}/100")
                lines.append(f"- Country: {enrichment.country_code}")
                lines.append(f"- ISP: {enrichment.isp}")
                if enrichment.is_tor:
                    lines.append(f"- **Tor Exit Node:** [!] YES")
                lines.append(f"- Total Reports: {enrichment.total_reports}")
                lines.append("")

            if alert.context_factors:
                lines.append("**Severity Upgrade Reasons:**")
                lines.append("")
                for factor in alert.context_factors:
                    lines.append(f"- {factor}")
                lines.append("")

            lines.append("---")
            lines.append("")

        content = '\n'.join(lines)
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(content)

        logger.info(f"Markdown report saved: {output_path}")
        return output_path

    def generate_excel(self, alerts, enrichments, metadata=None) -> Path:
        """Generate multi-sheet Excel report."""
        timestamp = self._generate_timestamp()
        output_path = self.output_dir / f"brute_force_report_{timestamp}.xlsx"

        wb = Workbook()
        wb.remove(wb.active)

        self._excel_summary_sheet(wb, alerts, metadata)
        self._excel_alerts_sheet(wb, alerts, enrichments)
        self._excel_enrichment_sheet(wb, alerts, enrichments)
        self._excel_mitre_sheet(wb, alerts)

        wb.save(output_path)
        logger.info(f"Excel report saved: {output_path}")
        return output_path

    def _excel_summary_sheet(self, wb, alerts, metadata):
        ws = wb.create_sheet("Summary")
        header_font = Font(bold=True, color="FFFFFF", size=14)
        header_fill = PatternFill("solid", fgColor="305496")
        title_font = Font(bold=True, size=18)

        ws['A1'] = "SSH Brute Force Detection Report"
        ws['A1'].font = title_font
        ws.merge_cells('A1:D1')

        ws['A2'] = f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        ws.merge_cells('A2:D2')

        row = 4
        ws[f'A{row}'] = "Report Metadata"
        ws[f'A{row}'].font = Font(bold=True, size=12)
        row += 1

        if metadata:
            for key, value in metadata.items():
                ws[f'A{row}'] = key.replace('_', ' ').title()
                ws[f'A{row}'].font = Font(bold=True)
                ws[f'B{row}'] = str(value)
                row += 1

        ws[f'A{row}'] = "Total Alerts"
        ws[f'A{row}'].font = Font(bold=True)
        ws[f'B{row}'] = len(alerts)
        row += 2

        ws[f'A{row}'] = "Severity Breakdown"
        ws[f'A{row}'].font = Font(bold=True, size=12)
        row += 1

        ws[f'A{row}'] = "Severity"
        ws[f'B{row}'] = "Count"
        ws[f'C{row}'] = "Percentage"
        for col in ['A', 'B', 'C']:
            ws[f'{col}{row}'].font = header_font
            ws[f'{col}{row}'].fill = header_fill
            ws[f'{col}{row}'].alignment = Alignment(horizontal='center')
        row += 1

        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        for alert in alerts:
            severity_counts[alert.severity.value] += 1

        total = len(alerts) if alerts else 1
        for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            count = severity_counts[sev]
            pct = (count / total * 100) if alerts else 0

            ws[f'A{row}'] = sev
            ws[f'B{row}'] = count
            ws[f'C{row}'] = f"{pct:.1f}%"

            fill = PatternFill("solid", fgColor=SEVERITY_COLORS[sev])
            font_color = SEVERITY_FONT_COLORS[sev]
            for col in ['A', 'B', 'C']:
                ws[f'{col}{row}'].fill = fill
                ws[f'{col}{row}'].font = Font(bold=True, color=font_color)
                ws[f'{col}{row}'].alignment = Alignment(horizontal='center')
            row += 1

        ws.column_dimensions['A'].width = 25
        ws.column_dimensions['B'].width = 15
        ws.column_dimensions['C'].width = 15

    def _excel_alerts_sheet(self, wb, alerts, enrichments):
        ws = wb.create_sheet("Alerts")
        headers = [
            "Severity", "Upgraded", "IP Address", "Attempts", "Duration (s)",
            "First Seen", "Last Seen", "Targeted Users", "Critical Target",
            "Country", "Abuse Score", "Is Tor", "ISP", "MITRE Technique"
        ]

        header_font = Font(bold=True, color="FFFFFF")
        header_fill = PatternFill("solid", fgColor="305496")
        for col_idx, header in enumerate(headers, 1):
            cell = ws.cell(row=1, column=col_idx, value=header)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = Alignment(horizontal='center', vertical='center')

        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        sorted_alerts = sorted(
            alerts,
            key=lambda a: (severity_order[a.severity.value], -a.attempt_count)
        )

        for row_idx, alert in enumerate(sorted_alerts, 2):
            enrichment = enrichments.get(alert.source_ip)

            ws.cell(row=row_idx, column=1, value=alert.severity.value)
            ws.cell(row=row_idx, column=2, value='YES' if alert.severity_upgraded else 'no')
            ws.cell(row=row_idx, column=3, value=alert.source_ip)
            ws.cell(row=row_idx, column=4, value=alert.attempt_count)
            ws.cell(row=row_idx, column=5, value=alert.duration_seconds())
            ws.cell(row=row_idx, column=6, value=alert.first_seen.strftime('%Y-%m-%d %H:%M:%S'))
            ws.cell(row=row_idx, column=7, value=alert.last_seen.strftime('%Y-%m-%d %H:%M:%S'))
            ws.cell(row=row_idx, column=8, value=', '.join(sorted(alert.targeted_users)))
            ws.cell(row=row_idx, column=9, value='YES' if alert.has_critical_target else 'no')

            if enrichment and not enrichment.error:
                ws.cell(row=row_idx, column=10, value=enrichment.country_code)
                ws.cell(row=row_idx, column=11, value=enrichment.abuse_score)
                ws.cell(row=row_idx, column=12, value='YES' if enrichment.is_tor else 'no')
                ws.cell(row=row_idx, column=13, value=enrichment.isp)
            else:
                for col in [10, 11, 12, 13]:
                    ws.cell(row=row_idx, column=col, value='-')

            ws.cell(row=row_idx, column=14, value=alert.mitre_technique)

            fill = PatternFill("solid", fgColor=SEVERITY_COLORS[alert.severity.value])
            font_color = SEVERITY_FONT_COLORS[alert.severity.value]
            ws.cell(row=row_idx, column=1).fill = fill
            ws.cell(row=row_idx, column=1).font = Font(bold=True, color=font_color)
            ws.cell(row=row_idx, column=1).alignment = Alignment(horizontal='center')

        column_widths = [10, 10, 18, 10, 12, 20, 20, 35, 10, 10, 12, 8, 30, 15]
        for col_idx, width in enumerate(column_widths, 1):
            ws.column_dimensions[get_column_letter(col_idx)].width = width

        ws.freeze_panes = 'A2'
        ws.auto_filter.ref = ws.dimensions

    def _excel_enrichment_sheet(self, wb, alerts, enrichments):
        ws = wb.create_sheet("IOC Enrichment")
        headers = [
            "IP Address", "Abuse Score", "Country", "ISP", "Domain",
            "Usage Type", "Is Tor", "Total Reports", "Last Reported"
        ]

        header_font = Font(bold=True, color="FFFFFF")
        header_fill = PatternFill("solid", fgColor="305496")
        for col_idx, header in enumerate(headers, 1):
            cell = ws.cell(row=1, column=col_idx, value=header)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = Alignment(horizontal='center', vertical='center')

        row_idx = 2
        for alert in alerts:
            enrichment = enrichments.get(alert.source_ip)
            if not enrichment:
                continue

            ws.cell(row=row_idx, column=1, value=alert.source_ip)

            if not enrichment.error:
                ws.cell(row=row_idx, column=2, value=enrichment.abuse_score)
                ws.cell(row=row_idx, column=3, value=enrichment.country_code)
                ws.cell(row=row_idx, column=4, value=enrichment.isp)
                ws.cell(row=row_idx, column=5, value=enrichment.domain)
                ws.cell(row=row_idx, column=6, value=enrichment.usage_type)
                ws.cell(row=row_idx, column=7, value='YES' if enrichment.is_tor else 'no')
                ws.cell(row=row_idx, column=8, value=enrichment.total_reports)
                ws.cell(row=row_idx, column=9, value=str(enrichment.last_reported_at or '-'))

                if enrichment.abuse_score >= 75:
                    fill = PatternFill("solid", fgColor='FFC7CE')
                    ws.cell(row=row_idx, column=2).fill = fill
                    ws.cell(row=row_idx, column=2).font = Font(bold=True, color='9C0006')
            else:
                ws.cell(row=row_idx, column=2, value='ERROR')
                ws.cell(row=row_idx, column=3, value=enrichment.error)

            row_idx += 1

        column_widths = [18, 12, 10, 30, 25, 18, 8, 15, 22]
        for col_idx, width in enumerate(column_widths, 1):
            ws.column_dimensions[get_column_letter(col_idx)].width = width

        ws.freeze_panes = 'A2'
        ws.auto_filter.ref = ws.dimensions

    def _excel_mitre_sheet(self, wb, alerts):
        ws = wb.create_sheet("MITRE Mapping")

        ws['A1'] = "MITRE ATT&CK Technique Reference"
        ws['A1'].font = Font(bold=True, size=14)
        ws.merge_cells('A1:D1')

        ws['A2'] = "Techniques detected in this report:"
        ws.merge_cells('A2:D2')

        headers = ["Technique ID", "Name", "URL", "Alerts Mapped"]
        header_font = Font(bold=True, color="FFFFFF")
        header_fill = PatternFill("solid", fgColor="305496")

        for col_idx, header in enumerate(headers, 1):
            cell = ws.cell(row=4, column=col_idx, value=header)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = Alignment(horizontal='center')

        technique_counts = {}
        for alert in alerts:
            tech = alert.mitre_technique
            technique_counts[tech] = technique_counts.get(tech, 0) + 1

        technique_names = {
            'T1110': 'Brute Force',
            'T1110.001': 'Password Guessing',
            'T1110.002': 'Password Cracking',
            'T1110.003': 'Password Spraying',
            'T1110.004': 'Credential Stuffing',
        }

        row = 5
        for tech_id, count in sorted(technique_counts.items()):
            name = technique_names.get(tech_id, 'Unknown')
            url = f"https://attack.mitre.org/techniques/{tech_id.replace('.', '/')}/"

            ws.cell(row=row, column=1, value=tech_id)
            ws.cell(row=row, column=2, value=name)
            ws.cell(row=row, column=3, value=url)
            ws.cell(row=row, column=4, value=count)
            row += 1

        ws.column_dimensions['A'].width = 15
        ws.column_dimensions['B'].width = 25
        ws.column_dimensions['C'].width = 55
        ws.column_dimensions['D'].width = 15

    def generate_html(self, alerts, enrichments, metadata=None) -> Path:
        """Generate styled HTML report for browser viewing."""
        timestamp = self._generate_timestamp()
        output_path = self.output_dir / f"brute_force_report_{timestamp}.html"

        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        for alert in alerts:
            severity_counts[alert.severity.value] += 1

        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        sorted_alerts = sorted(
            alerts,
            key=lambda a: (severity_order[a.severity.value], -a.attempt_count)
        )

        css = """
        body { font-family: -apple-system, Segoe UI, Roboto, sans-serif;
               max-width: 1200px; margin: 20px auto; padding: 20px;
               color: #333; line-height: 1.6; }
        h1 { color: #1a365d; border-bottom: 3px solid #305496; padding-bottom: 10px; }
        h2 { color: #305496; margin-top: 30px; }
        h3 { color: #2c5282; }
        .meta { color: #666; font-style: italic; }
        table { border-collapse: collapse; width: 100%; margin: 15px 0; }
        th { background: #305496; color: white; padding: 10px; text-align: left; }
        td { padding: 10px; border-bottom: 1px solid #ddd; }
        tr:nth-child(even) { background: #f9f9f9; }
        .severity { padding: 4px 10px; border-radius: 3px; font-weight: bold;
                    display: inline-block; }
        .severity-CRITICAL { background: #FFC7CE; color: #9C0006; }
        .severity-HIGH { background: #FFD966; color: #9C5700; }
        .severity-MEDIUM { background: #FFF2CC; color: #7F6000; }
        .severity-LOW { background: #E2EFDA; color: #375623; }
        .upgraded { background: #305496; color: white; padding: 2px 8px;
                    border-radius: 3px; font-size: 0.85em; margin-left: 8px; }
        .alert-box { background: #f5f5f5; padding: 15px; margin: 15px 0;
                     border-left: 4px solid #305496; border-radius: 3px; }
        .warning { background: #fff3cd; border-left-color: #ffc107; padding: 10px; }
        .ip { font-family: monospace; background: #eee; padding: 2px 6px;
              border-radius: 3px; }
        ul { padding-left: 25px; }
        .footer { margin-top: 40px; color: #888; font-size: 0.9em;
                  text-align: center; }
        """

        html_parts = []
        html_parts.append("<!DOCTYPE html>")
        html_parts.append("<html><head>")
        html_parts.append("<meta charset='UTF-8'>")
        html_parts.append("<title>SSH Brute Force Report</title>")
        html_parts.append(f"<style>{css}</style>")
        html_parts.append("</head><body>")

        html_parts.append("<h1>SSH Brute Force Detection Report</h1>")
        now = datetime.now()
        html_parts.append(f"<p class='meta'>Generated: "
                          f"{now.strftime('%Y-%m-%d %H:%M:%S')}</p>")
        if metadata and metadata.get('source_log'):
            html_parts.append(f"<p class='meta'>Source: "
                              f"<code>{metadata['source_log']}</code></p>")

        html_parts.append("<h2>Executive Summary</h2>")
        html_parts.append(f"<p>Detected <strong>{len(alerts)} brute force "
                          f"attack attempts</strong>.</p>")

        html_parts.append("<table>")
        html_parts.append("<tr><th>Severity</th><th>Count</th></tr>")
        for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            html_parts.append(f"<tr><td><span class='severity severity-{sev}'>"
                              f"{sev}</span></td>"
                              f"<td>{severity_counts[sev]}</td></tr>")
        html_parts.append("</table>")

        html_parts.append("<h2>Alert Details</h2>")
        for idx, alert in enumerate(sorted_alerts, 1):
            enrichment = enrichments.get(alert.source_ip)

            html_parts.append("<div class='alert-box'>")
            upgraded_html = "<span class='upgraded'>UPGRADED</span>" \
                            if alert.severity_upgraded else ""
            html_parts.append(
                f"<h3>{idx}. <span class='severity severity-"
                f"{alert.severity.value}'>{alert.severity.value}</span> "
                f"<span class='ip'>{alert.source_ip}</span>{upgraded_html}</h3>"
            )

            html_parts.append("<ul>")
            html_parts.append(f"<li><strong>Attempts:</strong> {alert.attempt_count}</li>")
            html_parts.append(f"<li><strong>Duration:</strong> "
                              f"{alert.duration_seconds():.0f} seconds</li>")
            html_parts.append(f"<li><strong>First seen:</strong> "
                              f"{alert.first_seen.strftime('%Y-%m-%d %H:%M:%S')}</li>")
            html_parts.append(f"<li><strong>Last seen:</strong> "
                              f"{alert.last_seen.strftime('%Y-%m-%d %H:%M:%S')}</li>")

            mitre_url = (f"https://attack.mitre.org/techniques/"
                         f"{alert.mitre_technique.replace('.', '/')}/")
            html_parts.append(f"<li><strong>MITRE ATT&CK:</strong> "
                              f"<a href='{mitre_url}' target='_blank'>"
                              f"{alert.mitre_technique}</a></li>")
            html_parts.append("</ul>")

            users_str = ', '.join(f"<code>{u}</code>"
                                  for u in sorted(alert.targeted_users))
            html_parts.append(f"<p><strong>Targeted Users:</strong> {users_str}</p>")

            if alert.has_critical_target:
                html_parts.append("<div class='warning'>"
                                  "<strong>[!] Critical accounts targeted</strong>"
                                  "</div>")

            if enrichment and not enrichment.error:
                html_parts.append("<p><strong>Threat Intelligence:</strong></p>")
                html_parts.append("<ul>")
                html_parts.append(f"<li>Abuse Score: <strong>"
                                  f"{enrichment.abuse_score}/100</strong></li>")
                html_parts.append(f"<li>Country: {enrichment.country_code}</li>")
                html_parts.append(f"<li>ISP: {enrichment.isp}</li>")
                if enrichment.is_tor:
                    html_parts.append("<li><strong>Tor Exit Node: [!] YES</strong></li>")
                html_parts.append(f"<li>Total Reports: {enrichment.total_reports}</li>")
                html_parts.append("</ul>")

            if alert.context_factors:
                html_parts.append("<p><strong>Severity Upgrade Reasons:</strong></p>")
                html_parts.append("<ul>")
                for factor in alert.context_factors:
                    html_parts.append(f"<li>{factor}</li>")
                html_parts.append("</ul>")

            html_parts.append("</div>")

        html_parts.append("<div class='footer'>")
        html_parts.append("Report generated by SSH Brute Force Detector v2.0")
        html_parts.append("</div>")

        html_parts.append("</body></html>")

        content = '\n'.join(html_parts)
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(content)

        logger.info(f"HTML report saved: {output_path}")
        return output_path

    def generate_all(self, alerts, enrichments, metadata=None) -> dict:
        """Generate all formats and return paths."""
        return {
            'json': self.generate_json(alerts, enrichments, metadata),
            'markdown': self.generate_markdown(alerts, enrichments, metadata),
            'excel': self.generate_excel(alerts, enrichments, metadata),
            'html': self.generate_html(alerts, enrichments, metadata),
        }