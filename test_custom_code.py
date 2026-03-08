"""
Test Vulnerability Detection on Custom Source Code
This script tests the vulnerability detection on any Python file
"""

import sys
import json
import os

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

# Configuration
threshold_fine = [0.9999, 0.999, 0.99, 0.9, 0.5, 0.1, 0.01, 0.001, 0.0001]
threshold_standard = [0.9, 0.8, 0.7, 0.6, 0.5, 0.4, 0.3, 0.2, 0.1]

# Parse arguments
if len(sys.argv) < 3:
    print("\nUsage: python test_custom_code.py <vulnerability_type> <source_file> [fine]")
    print("\nExample: python test_custom_code.py sql examples/custom_sql_vulnerable.py fine")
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
print(f"Custom Code Vulnerability Detection")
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
    print(f"✓ Source code loaded successfully")
    print(f"  Length: {len(sourcecode)} characters")
    print(f"  Lines: {sourcecode.count(chr(10)) + 1}")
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
    print("\nAvailable models in model/:")
    if os.path.exists("model"):
        for f in os.listdir("model"):
            if f.endswith(".h5"):
                print(f"  - {f}")
    sys.exit(1)

try:
    # Load without compiling first (avoids optimizer issues)
    model = load_model(lstm_model_path, custom_objects={'f1_loss': myutils.f1_loss, 'f1': myutils.f1}, compile=False)
    # Recompile with current optimizer settings
    from tensorflow.keras.optimizers import Adam
    model.compile(loss=myutils.f1_loss, optimizer=Adam(learning_rate=0.001), metrics=[myutils.f1])
    print(f"✓ LSTM model loaded successfully (recompiled for compatibility)")
except Exception as e:
    print(f"ERROR loading LSTM model: {e}")
    sys.exit(1)

# Process the code
print(f"\n{'='*70}")
print(f"Running vulnerability detection...")
print(f"{'='*70}\n")

step = 5
fulllength = 200

try:
    # Find comments
    commentareas = myutils.findComments(sourcecode)
    print(f"Found {len(commentareas)} comment areas")
    
    # Extract filename for output
    filename = os.path.basename(source_file).replace('.py', '')
    output_name = f"custom_{filename}_{mode}"
    
    print(f"\nAnalyzing code for {mode} vulnerabilities...")
    print(f"This may take a moment...\n")
    
    # Run the visual detection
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
    
    print(f"\n{'='*70}")
    print(f"✓ Analysis complete!")
    print(f"{'='*70}")
    print(f"\nOutput image saved as: demo_{mode}_{filename}__NEW.png")
    print(f"\nColor legend:")
    print(f"  🔴 Dark Red/Red: High vulnerability probability")
    print(f"  🟠 Orange/Yellow: Medium vulnerability probability")
    print(f"  🟢 Green: Low vulnerability probability (safe)")
    print(f"  ⚫ Grey: Comments (not analyzed)")
    print(f"\nInterpretation:")
    print(f"  - Red/orange areas indicate potential {mode} vulnerabilities")
    print(f"  - Review these sections carefully")
    print(f"  - Green areas are likely safe")
    
except Exception as e:
    print(f"\n❌ ERROR during processing: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)
