"""
OWASP-Style Vulnerability Assessment Report Generator
Converts vulnerability detection results into professional PDF reports
"""

import os
import sys
from datetime import datetime
from io import BytesIO
import json

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        PageBreak, Image, KeepTogether, ListFlowable, ListItem
    )
    from reportlab.graphics.shapes import Drawing
    from reportlab.graphics.charts.piecharts import Pie
    from reportlab.graphics.charts.barcharts import VerticalBarChart
    from reportlab.pdfgen import canvas
    from reportlab.lib.colors import HexColor
    print("✓ ReportLab imported successfully")
except ImportError:
    print("ERROR: ReportLab not installed. Installing...")
    os.system("pip install reportlab")
    print("Please run the script again after installation.")
    sys.exit(1)


# OWASP Color Scheme (matching PNG output)
COLORS = {
    'critical': HexColor('#D32F2F'),      # Dark Red
    'high': HexColor('#F57C00'),          # Orange
    'medium': HexColor('#FBC02D'),        # Yellow
    'low': HexColor('#388E3C'),           # Green
    'info': HexColor('#455A64'),          # Grey
    'safe': HexColor('#4CAF50'),          # Light Green
    'comment': HexColor('#9E9E9E'),       # Light Grey
    'header_bg': HexColor('#1A237E'),     # Dark Blue
    'header_text': colors.white,
    'border': HexColor('#BDBDBD'),
}

# OWASP Top 10 2021 Categories
OWASP_CATEGORIES = {
    'sql': {
        'id': 'A03:2021',
        'name': 'Injection',
        'cwe': 'CWE-89',
        'description': 'SQL Injection vulnerabilities occur when untrusted data is sent to an interpreter as part of a command or query.'
    },
    'xss': {
        'id': 'A03:2021',
        'name': 'Injection',
        'cwe': 'CWE-79',
        'description': 'Cross-Site Scripting (XSS) allows attackers to inject malicious scripts into web pages.'
    }
}


class VulnerabilityReport:
    """Generate OWASP-style vulnerability assessment reports"""
    
    def __init__(self, vulnerability_type, source_file, output_png=None):
        self.vulnerability_type = vulnerability_type
        self.source_file = source_file
        self.output_png = output_png
        self.timestamp = datetime.now()
        self.vulnerabilities = []
        self.source_code = ""
        self.story = []
        
        # Load source code
        if os.path.exists(source_file):
            with open(source_file, 'r', encoding='utf-8') as f:
                self.source_code = f.read()
        
        # Setup styles
        self.styles = getSampleStyleSheet()
        self._setup_custom_styles()
        
    def _setup_custom_styles(self):
        """Create custom paragraph styles"""
        # Title style
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            textColor=COLORS['header_bg'],
            spaceAfter=30,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        ))
        
        # Subtitle style
        self.styles.add(ParagraphStyle(
            name='CustomSubtitle',
            parent=self.styles['Normal'],
            fontSize=14,
            textColor=colors.grey,
            spaceAfter=12,
            alignment=TA_CENTER,
            fontName='Helvetica'
        ))
        
        # Section header
        self.styles.add(ParagraphStyle(
            name='SectionHeader',
            parent=self.styles['Heading2'],
            fontSize=16,
            textColor=COLORS['header_bg'],
            spaceAfter=12,
            spaceBefore=12,
            fontName='Helvetica-Bold',
            borderWidth=0,
            borderColor=COLORS['header_bg'],
            borderPadding=5,
            backColor=HexColor('#E8EAF6')
        ))
        
        # Code style
        self.styles.add(ParagraphStyle(
            name='CodeBlock',
            parent=self.styles['Normal'],
            fontSize=9,
            fontName='Courier',
            textColor=HexColor('#212121'),
            backColor=HexColor('#F5F5F5'),
            leftIndent=20,
            rightIndent=20,
            spaceBefore=6,
            spaceAfter=6
        ))
        
        # Severity badge
        self.styles.add(ParagraphStyle(
            name='SeverityBadge',
            parent=self.styles['Normal'],
            fontSize=12,
            fontName='Helvetica-Bold',
            textColor=colors.white,
            alignment=TA_CENTER
        ))
    
    def analyze_vulnerabilities(self, predictions):
        """Analyze code and extract vulnerability information"""
        lines = self.source_code.split('\n')
        
        for i, (line_num, probability) in enumerate(predictions):
            if probability > 0.5:  # High probability threshold
                severity = self._calculate_severity(probability)
                
                # Extract context (5 lines before and after)
                start = max(0, line_num - 5)
                end = min(len(lines), line_num + 6)
                context = '\n'.join(lines[start:end])
                
                vuln = {
                    'id': f"VULN-{self.vulnerability_type.upper()}-{i+1:03d}",
                    'line_number': line_num + 1,
                    'severity': severity,
                    'probability': probability,
                    'code_snippet': lines[line_num] if line_num < len(lines) else "",
                    'context': context,
                    'owasp_category': OWASP_CATEGORIES.get(self.vulnerability_type, {}),
                }
                
                self.vulnerabilities.append(vuln)
    
    def _calculate_severity(self, probability):
        """Calculate severity based on probability"""
        if probability >= 0.9:
            return 'critical'
        elif probability >= 0.7:
            return 'high'
        elif probability >= 0.5:
            return 'medium'
        elif probability >= 0.3:
            return 'low'
        else:
            return 'info'
    
    def _create_header_footer(self, canvas, doc):
        """Add header and footer to each page"""
        canvas.saveState()
        
        # Header
        canvas.setFillColor(COLORS['header_bg'])
        canvas.rect(0, letter[1] - 0.75*inch, letter[0], 0.75*inch, fill=True, stroke=False)
        
        canvas.setFillColor(colors.white)
        canvas.setFont('Helvetica-Bold', 14)
        canvas.drawString(inch, letter[1] - 0.5*inch, "Vulnerability Assessment Report")
        
        # Footer
        canvas.setFillColor(colors.grey)
        canvas.setFont('Helvetica', 9)
        canvas.drawString(inch, 0.5*inch, f"Generated: {self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}")
        canvas.drawRightString(letter[0] - inch, 0.5*inch, f"Page {doc.page}")
        
        canvas.restoreState()
    
    def _create_cover_page(self):
        """Generate cover page"""
        # Title
        self.story.append(Spacer(1, 2*inch))
        self.story.append(Paragraph("Vulnerability Assessment Report", self.styles['CustomTitle']))
        self.story.append(Spacer(1, 0.3*inch))
        
        # Subtitle
        subtitle = f"OWASP Security Analysis - {OWASP_CATEGORIES.get(self.vulnerability_type, {}).get('name', 'Unknown')}"
        self.story.append(Paragraph(subtitle, self.styles['CustomSubtitle']))
        self.story.append(Spacer(1, 0.5*inch))
        
        # Report details table
        report_data = [
            ['Report Type:', self.vulnerability_type.upper().replace('_', ' ')],
            ['Source File:', os.path.basename(self.source_file)],
            ['Generation Date:', self.timestamp.strftime('%Y-%m-%d %H:%M:%S')],
            ['OWASP Category:', OWASP_CATEGORIES.get(self.vulnerability_type, {}).get('id', 'N/A')],
            ['CWE Reference:', OWASP_CATEGORIES.get(self.vulnerability_type, {}).get('cwe', 'N/A')],
            ['Total Findings:', str(len(self.vulnerabilities))],
        ]
        
        report_table = Table(report_data, colWidths=[2*inch, 4*inch])
        report_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), HexColor('#E8EAF6')),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTNAME', (1, 0), (1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 11),
            ('GRID', (0, 0), (-1, -1), 0.5, COLORS['border']),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('LEFTPADDING', (0, 0), (-1, -1), 12),
            ('RIGHTPADDING', (0, 0), (-1, -1), 12),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ]))
        
        self.story.append(report_table)
        self.story.append(Spacer(1, 1*inch))
        
        # Powered by
        self.story.append(Paragraph(
            "<i>Powered by Deep Learning Vulnerability Detection</i>",
            self.styles['CustomSubtitle']
        ))
        
        self.story.append(PageBreak())
    
    def _create_executive_summary(self):
        """Generate executive summary"""
        self.story.append(Paragraph("Executive Summary", self.styles['SectionHeader']))
        self.story.append(Spacer(1, 0.2*inch))
        
        # Count vulnerabilities by severity
        severity_counts = {
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0,
            'info': 0
        }
        
        for vuln in self.vulnerabilities:
            severity_counts[vuln['severity']] += 1
        
        # Summary text
        summary_text = f"""
        This report presents the findings of an automated vulnerability assessment conducted on 
        <b>{os.path.basename(self.source_file)}</b> using an automated deep learning vulnerability detection system.
        The analysis focused on detecting <b>{self.vulnerability_type.upper().replace('_', ' ')}</b> vulnerabilities
        classified under OWASP category <b>{OWASP_CATEGORIES.get(self.vulnerability_type, {}).get('id', 'N/A')}</b>.
        <br/><br/>
        A total of <b>{len(self.vulnerabilities)} potential vulnerabilities</b> were identified during the assessment.
        """
        
        self.story.append(Paragraph(summary_text, self.styles['BodyText']))
        self.story.append(Spacer(1, 0.3*inch))
        
        # Severity breakdown table
        severity_data = [
            ['Severity Level', 'Count', 'Percentage'],
            ['Critical', str(severity_counts['critical']), 
             f"{(severity_counts['critical']/max(len(self.vulnerabilities), 1)*100):.1f}%"],
            ['High', str(severity_counts['high']), 
             f"{(severity_counts['high']/max(len(self.vulnerabilities), 1)*100):.1f}%"],
            ['Medium', str(severity_counts['medium']), 
             f"{(severity_counts['medium']/max(len(self.vulnerabilities), 1)*100):.1f}%"],
            ['Low', str(severity_counts['low']), 
             f"{(severity_counts['low']/max(len(self.vulnerabilities), 1)*100):.1f}%"],
            ['Info', str(severity_counts['info']), 
             f"{(severity_counts['info']/max(len(self.vulnerabilities), 1)*100):.1f}%"],
        ]
        
        severity_table = Table(severity_data, colWidths=[2*inch, 1.5*inch, 1.5*inch])
        severity_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), COLORS['header_bg']),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, 1), COLORS['critical']),
            ('BACKGROUND', (0, 2), (-1, 2), COLORS['high']),
            ('BACKGROUND', (0, 3), (-1, 3), COLORS['medium']),
            ('BACKGROUND', (0, 4), (-1, 4), COLORS['low']),
            ('BACKGROUND', (0, 5), (-1, 5), COLORS['info']),
            ('TEXTCOLOR', (0, 1), (-1, 5), colors.white),
            ('FONTNAME', (0, 1), (0, -1), 'Helvetica-Bold'),
            ('GRID', (0, 0), (-1, -1), 1, colors.white),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('TOPPADDING', (0, 1), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 1), (-1, -1), 8),
        ]))
        
        self.story.append(severity_table)
        self.story.append(Spacer(1, 0.3*inch))
        
        # Add pie chart
        if len(self.vulnerabilities) > 0:
            self._add_severity_chart(severity_counts)
        
        self.story.append(PageBreak())
    
    def _add_severity_chart(self, severity_counts):
        """Add pie chart showing severity distribution"""
        drawing = Drawing(400, 200)
        pie = Pie()
        pie.x = 150
        pie.y = 50
        pie.width = 100
        pie.height = 100
        
        # Filter out zero counts
        labels = []
        data = []
        slice_colors = []
        
        for severity in ['critical', 'high', 'medium', 'low', 'info']:
            if severity_counts[severity] > 0:
                labels.append(f"{severity.capitalize()} ({severity_counts[severity]})")
                data.append(severity_counts[severity])
                slice_colors.append(COLORS[severity])
        
        pie.data = data
        pie.labels = labels
        pie.slices.strokeWidth = 0.5
        
        for i, color in enumerate(slice_colors):
            pie.slices[i].fillColor = color
        
        drawing.add(pie)
        self.story.append(drawing)
        self.story.append(Spacer(1, 0.2*inch))
    
    def _create_detailed_findings(self):
        """Generate detailed vulnerability findings"""
        self.story.append(Paragraph("Detailed Findings", self.styles['SectionHeader']))
        self.story.append(Spacer(1, 0.2*inch))
        
        if not self.vulnerabilities:
            self.story.append(Paragraph(
                "No vulnerabilities detected in the analyzed code.",
                self.styles['BodyText']
            ))
            return
        
        for i, vuln in enumerate(self.vulnerabilities, 1):
            self._add_vulnerability_detail(i, vuln)
            if i < len(self.vulnerabilities):
                self.story.append(Spacer(1, 0.3*inch))
    
    def _add_vulnerability_detail(self, index, vuln):
        """Add detailed information for a single vulnerability"""
        # Vulnerability header
        severity_color = COLORS[vuln['severity']]
        
        header_data = [[
            Paragraph(f"<b>{vuln['id']}</b>", self.styles['Normal']),
            Paragraph(f"<b>Line {vuln['line_number']}</b>", self.styles['Normal']),
            Paragraph(f"<b>{vuln['severity'].upper()}</b>", self.styles['SeverityBadge'])
        ]]
        
        header_table = Table(header_data, colWidths=[3*inch, 2*inch, 1.5*inch])
        header_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (1, 0), HexColor('#F5F5F5')),
            ('BACKGROUND', (2, 0), (2, 0), severity_color),
            ('TEXTCOLOR', (2, 0), (2, 0), colors.white),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('ALIGN', (2, 0), (2, 0), 'CENTER'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('LEFTPADDING', (0, 0), (-1, -1), 10),
            ('RIGHTPADDING', (0, 0), (-1, -1), 10),
            ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 1, COLORS['border']),
        ]))
        
        self.story.append(header_table)
        self.story.append(Spacer(1, 0.1*inch))
        
        # OWASP Category
        owasp_cat = vuln['owasp_category']
        category_text = f"""
        <b>OWASP Category:</b> {owasp_cat.get('id', 'N/A')} - {owasp_cat.get('name', 'Unknown')}<br/>
        <b>CWE Reference:</b> {owasp_cat.get('cwe', 'N/A')}<br/>
        <b>Confidence:</b> {vuln['probability']*100:.1f}%
        """
        self.story.append(Paragraph(category_text, self.styles['Normal']))
        self.story.append(Spacer(1, 0.1*inch))
        
        # Description
        self.story.append(Paragraph("<b>Description:</b>", self.styles['Normal']))
        self.story.append(Paragraph(owasp_cat.get('description', 'No description available.'), 
                                   self.styles['BodyText']))
        self.story.append(Spacer(1, 0.1*inch))
        
        # Vulnerable code snippet
        self.story.append(Paragraph("<b>Vulnerable Code:</b>", self.styles['Normal']))
        code_snippet = vuln['code_snippet'].replace('<', '&lt;').replace('>', '&gt;')
        self.story.append(Paragraph(f"<font name='Courier'>{code_snippet}</font>", self.styles['CodeBlock']))
        self.story.append(Spacer(1, 0.1*inch))
        
        # Impact
        impact = self._get_impact_description(self.vulnerability_type, vuln['severity'])
        self.story.append(Paragraph("<b>Potential Impact:</b>", self.styles['Normal']))
        self.story.append(Paragraph(impact, self.styles['BodyText']))
        self.story.append(Spacer(1, 0.1*inch))
        
        # Remediation
        remediation = self._get_remediation_advice(self.vulnerability_type)
        self.story.append(Paragraph("<b>Remediation:</b>", self.styles['Normal']))
        self.story.append(Paragraph(remediation, self.styles['BodyText']))
        self.story.append(Spacer(1, 0.1*inch))
        
        # References
        references = self._get_references(self.vulnerability_type)
        self.story.append(Paragraph("<b>References:</b>", self.styles['Normal']))
        for ref in references:
            self.story.append(Paragraph(f"• {ref}", self.styles['Normal']))
    
    def _get_impact_description(self, vuln_type, severity):
        """Get impact description based on vulnerability type"""
        impacts = {
            'sql': "Successful exploitation could allow attackers to view, modify, or delete sensitive data in the database, bypass authentication, or execute administrative operations.",
            'xss': "Attackers could execute malicious scripts in users' browsers, steal session tokens, deface websites, or redirect users to malicious sites."
        }
        return impacts.get(vuln_type, "Potential security impact depends on the specific vulnerability context.")
    
    def _get_remediation_advice(self, vuln_type):
        """Get remediation advice based on vulnerability type"""
        remediations = {
            'sql': "Use parameterized queries or prepared statements. Never concatenate user input directly into SQL queries. Implement input validation and use ORM frameworks where possible.",
            'xss': "Encode all user-supplied data before rendering in HTML. Use Content Security Policy (CSP) headers. Implement context-aware output encoding."
        }
        return remediations.get(vuln_type, "Implement proper input validation and follow secure coding practices.")
    
    def _get_references(self, vuln_type):
        """Get reference links based on vulnerability type"""
        owasp_cat = OWASP_CATEGORIES.get(vuln_type, {})
        cwe = owasp_cat.get('cwe', 'CWE-0')
        
        return [
            f"OWASP Top 10 2021: {owasp_cat.get('id', 'N/A')}",
            f"CWE: {cwe}",
            "OWASP Cheat Sheet Series: https://cheatsheetseries.owasp.org/",
            f"MITRE CWE: https://cwe.mitre.org/data/definitions/{cwe.split('-')[1]}.html"
        ]
    
    def _create_methodology(self):
        """Add methodology section"""
        self.story.append(PageBreak())
        self.story.append(Paragraph("Assessment Methodology", self.styles['SectionHeader']))
        self.story.append(Spacer(1, 0.2*inch))
        
        methodology_text = """
        <b>Deep Learning Vulnerability Detection</b> is an automated 
        vulnerability detection system that uses deep learning to identify security vulnerabilities in Python code.
        <br/><br/>
        <b>Detection Process:</b><br/>
        1. <b>Code Tokenization:</b> The source code is tokenized into individual code elements<br/>
        2. <b>Word2Vec Embedding:</b> Tokens are converted to 200-dimensional vectors using a pre-trained Word2Vec model<br/>
        3. <b>LSTM Analysis:</b> A Long Short-Term Memory neural network analyzes token sequences in context windows of 200 tokens<br/>
        4. <b>Vulnerability Classification:</b> Each code segment is classified with a probability score indicating vulnerability likelihood<br/>
        5. <b>Result Aggregation:</b> High-probability detections are reported with severity levels<br/>
        <br/>
        <b>Model Training:</b><br/>
        The LSTM models were trained on real-world security fixes from GitHub repositories, learning patterns from 
        actual vulnerability patches. This approach enables the system to detect vulnerabilities without relying on 
        manually-defined rules.
        <br/><br/>
        """
        
        self.story.append(Paragraph(methodology_text, self.styles['BodyText']))
    
    def generate_report(self, output_filename=None):
        """Generate the complete PDF report"""
        if output_filename is None:
            timestamp_str = self.timestamp.strftime('%Y%m%d_%H%M%S')
            output_filename = f"vulnerability_assessment_report_{timestamp_str}.pdf"
        
        # Create PDF document
        doc = SimpleDocTemplate(
            output_filename,
            pagesize=letter,
            rightMargin=inch,
            leftMargin=inch,
            topMargin=inch,
            bottomMargin=inch,
            title=f"Vulnerability Assessment Report - {self.vulnerability_type}",
            author="Automated Security Assessment",
            subject=f"Security Vulnerability Analysis - {os.path.basename(self.source_file)}"
        )
        
        # Build document sections
        self._create_cover_page()
        self._create_executive_summary()
        self._create_detailed_findings()
        self._create_methodology()
        
        # Build PDF
        doc.build(self.story, onFirstPage=self._create_header_footer, 
                 onLaterPages=self._create_header_footer)
        
        return output_filename


def main():
    """Main function to generate report from command line"""
    if len(sys.argv) < 3:
        print("\nUsage: python generate_owasp_report.py <vulnerability_type> <source_file> [output_pdf]")
        print("\nExample: python generate_owasp_report.py sql examples/custom_sql_vulnerable.py")
        sys.exit(1)
    
    vuln_type = sys.argv[1]
    source_file = sys.argv[2]
    output_pdf = sys.argv[3] if len(sys.argv) > 3 else None
    
    print(f"\n{'='*70}")
    print(f"OWASP Vulnerability Assessment Report Generator")
    print(f"{'='*70}\n")
    
    # Create report generator
    report = VulnerabilityReport(vuln_type, source_file)
    
    # For demonstration, create sample vulnerabilities
    # In real usage, this would come from actual vulnerability analysis
    print("Analyzing source code...")
    
    # Simulate vulnerability detection (replace with actual detection results)
    sample_predictions = [
        (45, 0.95),  # Line 45, 95% probability
        (67, 0.88),  # Line 67, 88% probability
        (89, 0.76),  # Line 89, 76% probability
    ]
    
    report.analyze_vulnerabilities(sample_predictions)
    
    print(f"Found {len(report.vulnerabilities)} potential vulnerabilities")
    
    # Generate PDF
    print("\nGenerating PDF report...")
    output_file = report.generate_report(output_pdf)
    
    print(f"\n{'='*70}")
    print(f"✓ Report generated successfully!")
    print(f"{'='*70}")
    print(f"\nOutput file: {output_file}")
    print(f"Total pages: ~{len(report.vulnerabilities) + 3}")
    print(f"File size: {os.path.getsize(output_file) / 1024:.1f} KB")
    print(f"\nThe report includes:")
    print(f"  • Cover page with assessment details")
    print(f"  • Executive summary with severity breakdown")
    print(f"  • Detailed findings for each vulnerability")
    print(f"  • OWASP category mappings")
    print(f"  • Remediation recommendations")
    print(f"  • Assessment methodology")


if __name__ == "__main__":
    main()
