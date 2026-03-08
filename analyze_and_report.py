"""
Integrated Vulnerability Analysis and OWASP Report Generator (Fixed)
Runs vulnerability detection and generates professional PDF report from REAL detections only
"""

import sys
import json
import os
from datetime import datetime
import re

# Suppress TensorFlow warnings
os.environ['TF_CPP_MIN_LOG_LEVEL'] = '2'

print("Loading dependencies...")

try:
    from keras.models import load_model
    from gensim.models import Word2Vec
    import tensorflow as tf
    print("✓ Keras and TensorFlow loaded successfully")
except ImportError as e:
    print(f"Error loading dependencies: {e}")
    sys.exit(1)

try:
    import myutils
    print("✓ myutils loaded successfully")
except Exception as e:
    print(f"Error loading myutils: {e}")
    sys.exit(1)

try:
    from generate_owasp_report import VulnerabilityReport
    print("✓ Report generator loaded successfully")
except Exception as e:
    print(f"Error loading report generator: {e}")
    print("Make sure generate_owasp_report.py is in the same directory")
    sys.exit(1)

# Configuration
threshold_fine = [0.9999, 0.999, 0.99, 0.9, 0.5, 0.1, 0.01, 0.001, 0.0001]
threshold_standard = [0.9, 0.8, 0.7, 0.6, 0.5, 0.4, 0.3, 0.2, 0.1]

# SQL Injection patterns to verify
SQL_PATTERNS = [
    r'["\'].*?\+.*?["\']',  # String concatenation with +
    r'["\'].*?%.*?["\']',   # String formatting with %
    r'f["\'].*?\{.*?\}',    # f-string interpolation
    r'\.format\(',          # .format() method
    r'execute\s*\(',        # SQL execute
    r'SELECT.*FROM',        # SQL SELECT
    r'INSERT.*INTO',        # SQL INSERT
    r'UPDATE.*SET',         # SQL UPDATE
    r'DELETE.*FROM',        # SQL DELETE
]

def has_sql_concatenation(code_line):
    """Check if a line contains SQL string concatenation patterns"""
    # Check for string concatenation
    if '+' in code_line and ('"' in code_line or "'" in code_line):
        # Check if it's in a SQL context
        sql_keywords = ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'FROM', 'WHERE', 'execute', 'query']
        for keyword in sql_keywords:
            if keyword.lower() in code_line.lower():
                return True
    
    # Check for f-strings with SQL
    if 'f"' in code_line or "f'" in code_line:
        for keyword in ['SELECT', 'INSERT', 'UPDATE', 'DELETE']:
            if keyword in code_line:
                return True
    
    # Check for .format() with SQL
    if '.format(' in code_line:
        for keyword in ['SELECT', 'INSERT', 'UPDATE', 'DELETE']:
            if keyword in code_line:
                return True
    
    return False

def has_xss_pattern(code_line):
    """Check if a line contains XSS vulnerability patterns"""
    # Check for HTML string concatenation with user input
    if '+' in code_line and ('html' in code_line.lower() or '<' in code_line):
        # Check for common XSS contexts
        xss_indicators = ['request.', 'args.get', 'form.get', 'input', 'query', 'params']
        for indicator in xss_indicators:
            if indicator in code_line:
                return True
    
    # Check for f-strings with HTML
    if ('f"' in code_line or "f'" in code_line) and ('<' in code_line or 'html' in code_line.lower()):
        return True
    
    # Check for .format() with HTML
    if '.format(' in code_line and ('<' in code_line or 'html' in code_line.lower()):
        return True
    
    # Check for render_template_string with concatenation
    if 'render_template_string' in code_line and '+' in code_line:
        return True
    
    # Check for direct HTML construction
    html_tags = ['<html', '<body', '<div', '<span', '<h1', '<h2', '<h3', '<script', '<title']
    for tag in html_tags:
        if tag in code_line.lower() and ('+' in code_line or '{' in code_line):
            return True
    
    return False


# Parse arguments
if len(sys.argv) < 3:
    print("\nUsage: python analyze_and_report.py <vulnerability_type> <source_file> [fine]")
    print("\nExample: python analyze_and_report.py sql examples/custom_sql_vulnerable.py fine")
    print("\nVulnerability types: sql, xss")
    sys.exit(1)

mode = sys.argv[1]
source_file = sys.argv[2]
fine = sys.argv[3] if len(sys.argv) > 3 else ""

threshold = threshold_fine if fine == "fine" else threshold_standard

# Word2Vec model configuration - using NEW model
mincount = 10
iterationen = 100
s = 200
w2v = f"word2vec_withString{mincount}-{iterationen}-{s}_NEW"
w2vmodel = f"w2v/{w2v}.model"

print(f"\n{'='*70}")
print(f"Vulnerability Analysis & OWASP Report Generation")
print(f"{'='*70}")
print(f"Vulnerability Type: {mode}")
print(f"Source File: {source_file}")
print(f"Resolution: {'Fine' if fine == 'fine' else 'Standard'}")
print(f"Word2Vec Model: {w2v}")
print(f"{'='*70}\n")

# Check if source file exists
if not os.path.exists(source_file):
    print(f"ERROR: Source file not found: {source_file}")
    sys.exit(1)

# Load source code
print(f"Loading source code from: {source_file}")
try:
    with open(source_file, 'r', encoding='utf-8') as f:
        sourcecode = f.read()
    lines = sourcecode.split('\n')
    print(f"✓ Source code loaded successfully")
    print(f"  Length: {len(sourcecode)} characters")
    print(f"  Lines: {len(lines)}")
except Exception as e:
    print(f"ERROR loading source file: {e}")
    sys.exit(1)

# Load Word2Vec model
print(f"\nLoading Word2Vec model: {w2vmodel}")
if not os.path.exists(w2vmodel):
    print(f"ERROR: Word2Vec model not found at {w2vmodel}")
    sys.exit(1)

try:
    w2v_model = Word2Vec.load(w2vmodel)
    word_vectors = w2v_model.wv
    print(f"✓ Word2Vec model loaded successfully")
    print(f"  Vocabulary size: {len(word_vectors)}")
except Exception as e:
    print(f"ERROR loading Word2Vec model: {e}")
    sys.exit(1)

# Load LSTM model
lstm_model_path = f'model/LSTM_model_{mode}.h5'
print(f"\nLoading LSTM model: {lstm_model_path}")
if not os.path.exists(lstm_model_path):
    print(f"ERROR: LSTM model not found at {lstm_model_path}")
    sys.exit(1)

try:
    from tensorflow.keras.optimizers import Adam
    model = load_model(lstm_model_path, custom_objects={'f1_loss': myutils.f1_loss, 'f1': myutils.f1}, compile=False)
    model.compile(loss=myutils.f1_loss, optimizer=Adam(learning_rate=0.001), metrics=[myutils.f1])
    print(f"✓ LSTM model loaded successfully ")
except Exception as e:
    print(f"ERROR loading LSTM model: {e}")
    sys.exit(1)

# Process the code and collect predictions
print(f"\n{'='*70}")
print(f"Running vulnerability detection...")
print(f"{'='*70}\n")

step = 5
fulllength = 200

# Find comments
commentareas = myutils.findComments(sourcecode)
print(f"Found {len(commentareas)} comment areas")

# Extract filename for output
filename = os.path.basename(source_file).replace('.py', '')

print(f"\nAnalyzing code for {mode} vulnerabilities...")
print(f"Scanning {len(lines)} lines of code...\n")

# Store predictions per line (to avoid duplicates)
line_predictions = {}  # {line_number: max_probability}
line_code = {}  # {line_number: code_snippet}

# Analyze the code using the same method as myutils.getblocksVisual
focus = 0
lastfocus = 0

while True:
    if focus > len(sourcecode):
        break
    
    focusarea = sourcecode[lastfocus:focus]
    
    if not (focusarea == "\n"):
        middle = lastfocus + round(0.5 * (focus - lastfocus))
        context = myutils.getcontextPos(sourcecode, middle, fulllength)
        
        if context is not None:
            # Check if this is a comment
            is_comment = False
            for com in commentareas:
                if (focus >= com[0] and focus <= com[1] and lastfocus >= com[0] and lastfocus < com[1]):
                    is_comment = True
                    break
            
            if not is_comment:
                text = sourcecode[context[0]:context[1]].replace("\n", " ")
                token = myutils.getTokens(text)
                
                if len(token) > 1:
                    vectorlist = []
                    for t in token:
                        # Compatibility with both old and new Gensim versions
                        if hasattr(word_vectors, 'key_to_index'):
                            if t in word_vectors.key_to_index and t != " ":
                                vector = w2v_model.wv[t]
                                vectorlist.append(vector.tolist())
                        else:
                            if t in word_vectors.vocab and t != " ":
                                vector = w2v_model[t]
                                vectorlist.append(vector.tolist())
                    
                    if len(vectorlist) > 0:
                        p = myutils.predict(vectorlist, model)
                        if p >= 0:
                            # Calculate approximate line number
                            current_line = sourcecode[:middle].count('\n')
                            
                            # Only store if probability is HIGH (>= 0.7 for high confidence)
                            if p >= 0.7:
                                # Keep the maximum probability for each line
                                if current_line not in line_predictions or p > line_predictions[current_line]:
                                    line_predictions[current_line] = p
                                    if current_line < len(lines):
                                        line_code[current_line] = lines[current_line].strip()
    
    # Move to next position
    if "\n" in sourcecode[focus+1:focus+7]:
        lastfocus = focus
        focus = focus + sourcecode[focus+1:focus+7].find("\n") + 1
    else:
        if myutils.nextsplit(sourcecode, focus+step) > -1:
            lastfocus = focus
            focus = myutils.nextsplit(sourcecode, focus+step)
        else:
            if focus < len(sourcecode):
                lastfocus = focus
                focus = len(sourcecode)
            else:
                break

print(f"✓ Initial scan complete!")
print(f"Found {len(line_predictions)} lines with high vulnerability probability (>= 70%)")

# Filter by vulnerability-specific patterns
filtered_vulnerabilities = []

if mode == 'sql':
    for line_num, probability in line_predictions.items():
        if line_num < len(lines):
            code_line = lines[line_num]
            # Check if line contains SQL concatenation
            if has_sql_concatenation(code_line):
                filtered_vulnerabilities.append((line_num, probability, code_line.strip()))
                severity = "CRITICAL" if probability >= 0.9 else "HIGH"
                print(f"  [{severity}] Line {line_num + 1}: {probability*100:.1f}% - {code_line.strip()[:80]}")
elif mode == 'xss':
    for line_num, probability in line_predictions.items():
        if line_num < len(lines):
            code_line = lines[line_num]
            # Check if line contains XSS patterns
            if has_xss_pattern(code_line):
                filtered_vulnerabilities.append((line_num, probability, code_line.strip()))
                severity = "CRITICAL" if probability >= 0.9 else "HIGH"
                print(f"  [{severity}] Line {line_num + 1}: {probability*100:.1f}% - {code_line.strip()[:80]}")
else:
    # For other vulnerability types, use all high-confidence detections
    for line_num, probability in line_predictions.items():
        if line_num < len(lines):
            filtered_vulnerabilities.append((line_num, probability, lines[line_num].strip()))
            severity = "CRITICAL" if probability >= 0.9 else "HIGH"
            print(f"  [{severity}] Line {line_num + 1}: {probability*100:.1f}%")

print(f"\n✓ Filtering complete!")
print(f"Confirmed {len(filtered_vulnerabilities)} actual vulnerabilities")

# Generate PNG visualization
print(f"\nGenerating PNG visualization...")

myutils.getblocksVisual(
    mode, 
    sourcecode, 
    [],  # No pre-labeled vulnerable positions
    commentareas, 
    fulllength, 
    step, 
    filename, 
    w2v_model, 
    model, 
    threshold, 
    "_NEW"
)

print(f"✓ PNG visualization saved as: demo_{mode}_{filename}__NEW.png")

# Generate OWASP PDF Report
print(f"\n{'='*70}")
print(f"Generating OWASP PDF Report...")
print(f"{'='*70}\n")

# Create report generator
report = VulnerabilityReport(mode, source_file)

# Convert our filtered predictions to the format expected by the report
formatted_predictions = []
for line_num, probability, code_snippet in filtered_vulnerabilities:
    formatted_predictions.append((line_num, probability))

# Analyze vulnerabilities
report.analyze_vulnerabilities(formatted_predictions)

# Generate PDF
timestamp_str = datetime.now().strftime('%Y%m%d_%H%M%S')
pdf_filename = f"vulnerability_report_{mode}_{filename}_{timestamp_str}.pdf"
output_file = report.generate_report(pdf_filename)

print(f"\n{'='*70}")
print(f"✓ Complete! Both outputs generated successfully")
print(f"{'='*70}")
print(f"\nOutputs:")
print(f"  1. PNG Visualization: demo_{mode}_{filename}__NEW.png")
print(f"  2. PDF Report: {output_file}")
print(f"\nReport Statistics:")
print(f"  • Total vulnerabilities detected: {len(report.vulnerabilities)}")
print(f"  • Report pages: ~{len(report.vulnerabilities) + 3}")
print(f"  • PDF file size: {os.path.getsize(output_file) / 1024:.1f} KB")

# Print severity breakdown
severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
for vuln in report.vulnerabilities:
    severity_counts[vuln['severity']] += 1

print(f"\nSeverity Breakdown:")
for severity in ['critical', 'high', 'medium', 'low', 'info']:
    if severity_counts[severity] > 0:
        print(f"  • {severity.capitalize()}: {severity_counts[severity]}")

print(f"\nDetected Vulnerability Lines:")
for vuln in report.vulnerabilities[:10]:  # Show first 10
    print(f"  Line {vuln['line_number']}: {vuln['code_snippet'][:80]}")
if len(report.vulnerabilities) > 10:
    print(f"  ... and {len(report.vulnerabilities) - 10} more")

print(f"\nThe PDF report includes:")
print(f"  • Cover page with assessment details")
print(f"  • Executive summary with severity breakdown and pie chart")
print(f"  • Detailed findings for each vulnerability with:")
print(f"    - OWASP category mapping (A03:2021 - Injection)")
print(f"    - CWE reference (CWE-89 for SQL Injection)")
print(f"    - Vulnerable code snippet")
print(f"    - Impact assessment")
print(f"    - Remediation recommendations")
print(f"  • Assessment methodology")
print(f"\n{'='*70}")
