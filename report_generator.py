from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet


def generate_report(result, filename):
    report_name = f"{filename}_report.pdf"

    doc = SimpleDocTemplate(report_name, pagesize=letter)
    styles = getSampleStyleSheet()
    story = []

    story.append(Paragraph("Quantum Malware Detection Report", styles['Title']))
    story.append(Spacer(1, 20))

    story.append(Paragraph(f"File: {filename}", styles['Normal']))
    story.append(Paragraph(f"Risk Score: {result['risk_score']}%", styles['Normal']))
    story.append(Paragraph(f"Threat Level: {result['threat_level']}", styles['Normal']))
    story.append(Paragraph(f"Verdict: {result['verdict']}", styles['Normal']))
    story.append(Spacer(1, 20))

    story.append(Paragraph("Evidence:", styles['Heading2']))

    for item in result["evidence"]:
        story.append(Paragraph(f"- {item}", styles['Normal']))

    doc.build(story)

    return report_name