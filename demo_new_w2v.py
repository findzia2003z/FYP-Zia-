"""
Demonstration script using the NEW Word2Vec model
This script handles compatibility issues with newer Keras/TensorFlow versions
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
    print("\nPlease install required packages:")
    print("pip install tensorflow keras gensim")
    sys.exit(1)

# Import myutils with error handling
try:
    import myutils
    print("✓ myutils loaded successfully")
except Exception as e:
    print(f"Error loading myutils: {e}")
    print("\nThis might be due to Keras API changes.")
    print("Trying to continue anyway...")

# Configuration
threshold1 = [0.9, 0.8, 0.7, 0.6, 0.5, 0.4, 0.3, 0.2, 0.1]
threshold2 = [0.9999, 0.999, 0.99, 0.9, 0.5, 0.1, 0.01, 0.001, 0.0001]

mode = "sql"
nr = "1"
fine = ""

# Parse command line arguments
if len(sys.argv) > 1:
    mode = sys.argv[1]
    if len(sys.argv) > 2:
        nr = sys.argv[2]
        if len(sys.argv) > 3:
            fine = sys.argv[3]

threshold = threshold2 if fine == "fine" else threshold1

# Word2Vec model configuration - using NEW model
mincount = 10
iterationen = 100
s = 200
w2v = f"word2vec_withString{mincount}-{iterationen}-{s}_NEW"
w2vmodel = f"w2v/{w2v}.model"

print(f"\n{'='*60}")
print(f"Vulnerability Detection Demonstration")
print(f"{'='*60}")
print(f"Vulnerability Type: {mode}")
print(f"Example Number: {nr}")
print(f"Resolution: {'Fine' if fine == 'fine' else 'Standard'}")
print(f"Word2Vec Model: {w2v}")
print(f"{'='*60}\n")

# Load Word2Vec model
print(f"Loading Word2Vec model: {w2vmodel}")
if not os.path.exists(w2vmodel):
    print(f"ERROR: Word2Vec model not found at {w2vmodel}")
    print("\nAvailable models in w2v/:")
    if os.path.exists("w2v"):
        for f in os.listdir("w2v"):
            if f.endswith(".model"):
                print(f"  - {f}")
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
    # Try loading without compiling first (avoids optimizer issues)
    model = load_model(lstm_model_path, custom_objects={'f1_loss': myutils.f1_loss, 'f1': myutils.f1}, compile=False)
    # Recompile with current optimizer settings
    from tensorflow.keras.optimizers import Adam
    model.compile(loss=myutils.f1_loss, optimizer=Adam(learning_rate=0.001), metrics=[myutils.f1])
    print(f"✓ LSTM model loaded successfully (recompiled for compatibility)")
except Exception as e:
    print(f"ERROR loading LSTM model: {e}")
    print("\nTrying alternative loading method...")
    try:
        # Alternative: load with default compile
        model = load_model(lstm_model_path, custom_objects={'f1_loss': myutils.f1_loss, 'f1': myutils.f1})
        print(f"✓ LSTM model loaded successfully")
    except Exception as e2:
        print(f"ERROR: {e2}")
        sys.exit(1)

# Load dataset
data_path = f'data/plain_{mode}'
print(f"\nLoading dataset: {data_path}")
if not os.path.exists(data_path):
    print(f"ERROR: Dataset not found at {data_path}")
    print("\nAvailable datasets in data/:")
    if os.path.exists("data"):
        for f in os.listdir("data"):
            if f.startswith("plain_"):
                print(f"  - {f}")
    sys.exit(1)

try:
    with open(data_path, 'r') as infile:
        data = json.load(infile)
    print(f"✓ Dataset loaded successfully")
    print(f"  Repositories: {len(data)}")
except Exception as e:
    print(f"ERROR loading dataset: {e}")
    sys.exit(1)

# Process example
print(f"\n{'='*60}")
print(f"Processing {mode} example {nr}...")
print(f"{'='*60}\n")

step = 5
fulllength = 200

try:
    identifying = myutils.getIdentifiers(mode, nr)
    print(f"Example identifiers: {identifying}")
    
    info = myutils.getFromDataset(identifying, data)
    sourcefull = info[0]
    
    print(f"\nSource code statistics:")
    print(f"  Length: {len(sourcefull)} characters")
    print(f"  Lines: {sourcefull.count(chr(10)) + 1}")
    
    commentareas = myutils.findComments(sourcefull)
    print(f"  Comment areas: {len(commentareas)}")
    
    print(f"\nRunning vulnerability detection...")
    print(f"This may take a moment...\n")
    
    myutils.getblocksVisual(mode, sourcefull, [], commentareas, fulllength, step, nr, w2v_model, model, threshold, "_NEW")
    
    print(f"\n{'='*60}")
    print(f"✓ Demonstration complete!")
    print(f"{'='*60}")
    print(f"\nOutput image saved as: {mode}-{nr}_NEW.png")
    print(f"\nColor legend:")
    print(f"  🔴 Dark Red/Red: High vulnerability probability")
    print(f"  🟠 Orange/Yellow: Medium vulnerability probability")
    print(f"  🟢 Green: Low vulnerability probability (safe)")
    print(f"  ⚫ Grey: Comments (not analyzed)")
    
except Exception as e:
    print(f"\n❌ ERROR during processing: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)
