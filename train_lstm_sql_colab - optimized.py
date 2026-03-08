"""
VUDENC LSTM Training Script for Google Colab
Train SQL Injection Detection Model on T4 GPU

Upload these files before running:
1. word2vec_withString10-100-200_NEW.model (or .wordvectors)
2. plain_sql (dataset)
3. myutils_colab.py

Runtime: ~30-60 minutes on T4 GPU
"""

import os
import sys
import json
import random
import pickle
import numpy as np
import time
from datetime import datetime

print("="*70)
print("VUDENC LSTM Training - SQL Injection Detection")
print("="*70)

# ============================================================================
# Step 1: Check GPU and Install Dependencies
# ============================================================================

print("\n[1/12] Checking GPU...")
try:
    import tensorflow as tf
    gpus = tf.config.list_physical_devices('GPU')
    if gpus:
        print(f"✓ GPU available: {gpus[0].name}")
        # Enable memory growth
        for gpu in gpus:
            tf.config.experimental.set_memory_growth(gpu, True)
    else:
        print("⚠️  No GPU found - training will be slow!")
        print("   Go to Runtime → Change runtime type → T4 GPU")
except Exception as e:
    print(f"Error checking GPU: {e}")

print("\n[2/12] Installing dependencies...")
os.system("pip install gensim scikit-learn psutil -q")

# Import dependencies
from tensorflow import keras
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Dense, LSTM
from tensorflow.keras.preprocessing import sequence
from tensorflow.keras import backend as K

from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
from sklearn.utils import class_weight

from gensim.models import KeyedVectors, Word2Vec

print(f"✓ TensorFlow {tf.__version__}")
print(f"✓ Dependencies installed")

# ============================================================================
# Step 2: Import Utilities
# ============================================================================

print("\n[3/12] Loading utility functions...")

# Check if myutils_colab.py exists
if not os.path.exists('myutils_colab.py'):
    print("❌ ERROR: myutils_colab.py not found!")
    print("Please upload myutils_colab.py before running this script.")
    sys.exit(1)

import myutils_colab as myutils
print("✓ Utilities loaded")

# ============================================================================
# Step 3: Configuration
# ============================================================================

print("\n[4/12] Configuration...")

# Model parameters
MODE = "sql"
STEP = 5              # Step length for sliding window
FULLLENGTH = 200      # Context length

# LSTM hyperparameters
DROPOUT = 0.2
NEURONS = 100
OPTIMIZER = "adam"
EPOCHS = 100
BATCH_SIZE = 128

# File paths - check for different possible names
W2V_FILES = [
    'word2vec_withString10-100-200_NEW.model',
    'word2vec_withString10-100-200_NEW.wordvectors',
    'word2vec_withString10-100-200.model'
]

W2V_MODEL = None
for f in W2V_FILES:
    if os.path.exists(f):
        W2V_MODEL = f
        break

DATA_FILE = "plain_sql"
OUTPUT_MODEL = "LSTM_model_sql.h5"

print(f"  Mode: {MODE}")
print(f"  Context length: {FULLLENGTH}")
print(f"  LSTM neurons: {NEURONS}")
print(f"  Epochs: {EPOCHS}")
print(f"  Batch size: {BATCH_SIZE}")

# ============================================================================
# Step 4: Check Required Files
# ============================================================================

print("\n[5/12] Checking required files...")

if W2V_MODEL is None:
    print("❌ ERROR: Word2Vec model not found!")
    print("Expected one of:")
    for f in W2V_FILES:
        print(f"  - {f}")
    sys.exit(1)
else:
    size = os.path.getsize(W2V_MODEL) / (1024*1024)
    print(f"✓ Word2Vec: {W2V_MODEL} ({size:.2f} MB)")
    if size < 100:
        print(f"  ⚠️  WARNING: File seems small - may be incomplete!")

if not os.path.exists(DATA_FILE):
    print(f"❌ ERROR: Dataset not found: {DATA_FILE}")
    sys.exit(1)
else:
    size = os.path.getsize(DATA_FILE) / (1024*1024)
    print(f"✓ Dataset: {DATA_FILE} ({size:.2f} MB)")

# ============================================================================
# Step 5: Load Word2Vec Model
# ============================================================================

print("\n[6/12] Loading Word2Vec model...")
start_time = time.time()

try:
    if W2V_MODEL.endswith('.wordvectors'):
        word_vectors = KeyedVectors.load(W2V_MODEL)
    else:
        model_w2v = Word2Vec.load(W2V_MODEL)
        word_vectors = model_w2v.wv
    
    load_time = time.time() - start_time
    print(f"✓ Loaded ({load_time:.2f}s)")
    print(f"  Vocabulary: {len(word_vectors):,} tokens")
    print(f"  Dimensions: {word_vectors.vector_size}")
    
except Exception as e:
    print(f"❌ ERROR loading Word2Vec: {e}")
    print("\nTry uploading the .model file instead of .wordvectors")
    sys.exit(1)

# ============================================================================
# Step 6: Load Dataset
# ============================================================================

print("\n[7/12] Loading dataset...")

with open(DATA_FILE, 'r') as infile:
    data = json.load(infile)

total_commits = sum(len(data[r]) for r in data)
print(f"✓ Loaded dataset")
print(f"  Repositories: {len(data)}")
print(f"  Commits: {total_commits}")

# ============================================================================
# Step 7: Create Training Samples
# ============================================================================

print("\n[8/12] Creating training samples...")
print("This may take 10-20 minutes...\n")

allblocks = []
progress = 0
total_repos = len(data)
sample_start = time.time()

for r in data:
    progress += 1
    if progress % 10 == 0:
        elapsed = time.time() - sample_start
        print(f"  Processing {progress}/{total_repos} repos ({elapsed:.1f}s)...")
    
    for c in data[r]:
        if "files" not in data[r][c]:
            continue
        
        for f in data[r][c]["files"]:
            if "source" not in data[r][c]["files"][f]:
                continue
            
            sourcecode = data[r][c]["files"][f]["source"]
            allbadparts = []
            
            for change in data[r][c]["files"][f]["changes"]:
                badparts = change["badparts"]
                
                for bad in badparts:
                    pos = myutils.findposition(bad, sourcecode)
                    if not -1 in pos:
                        allbadparts.append(bad)
            
            if len(allbadparts) > 0:
                positions = myutils.findpositions(allbadparts, sourcecode)
                blocks = myutils.getblocks(sourcecode, positions, STEP, FULLLENGTH)
                
                for b in blocks:
                    allblocks.append(b)

sample_time = time.time() - sample_start
print(f"\n✓ Created {len(allblocks):,} samples ({sample_time:.1f}s)")

vulnerable = sum(1 for b in allblocks if b[1] == 0)
safe = len(allblocks) - vulnerable
print(f"  Vulnerable: {vulnerable:,} ({100*vulnerable/len(allblocks):.1f}%)")
print(f"  Safe: {safe:,} ({100*safe/len(allblocks):.1f}%)")

# Check memory
import psutil
mem = psutil.virtual_memory()
available_gb = mem.available / (1024**3)
print(f"\n  Available RAM: {available_gb:.1f} GB")
print(f"  Training on ALL {len(allblocks):,} samples")

# ============================================================================
# NEW STEPS 8-11: RAM-Optimized Embedding Approach
# ============================================================================

print("\n[8/12] Optimizing Data: Creating Embedding Matrix...")

# 1. Build the Embedding Matrix from Word2Vec
# This moves the vector lookup FROM the hard drive TO the GPU memory
vocab_size = len(word_vectors) + 1  # +1 for zero padding
embedding_dim = word_vectors.vector_size
embedding_matrix = np.zeros((vocab_size, embedding_dim))

# Create a map: Word -> Integer ID
word_to_index = {}

print("  Extracting weights from Word2Vec...")
# word_vectors.key_to_index is standard in Gensim 4.x
# If using older Gensim, might need word_vectors.vocab
for i, word in enumerate(word_vectors.index_to_key):
    idx = i + 1 # Start from 1, because 0 is reserved for padding
    word_to_index[word] = idx
    embedding_matrix[idx] = word_vectors[word]

print(f"✓ Embedding Matrix built: {embedding_matrix.shape}")
print(f"  Size in memory: {embedding_matrix.nbytes / (1024*1024):.2f} MB")


print("\n[9/12] Encoding samples to Integers...")

X_integers = []
y_labels = []

# Convert text code to lists of integers
# e.g., ["SELECT", "*", "FROM"] -> [45, 12, 893]
for block in allblocks:
    code = block[0]
    label = block[1]
    tokens = myutils.getTokens(code)
    
    int_sequence = []
    for t in tokens:
        if t in word_to_index:
            int_sequence.append(word_to_index[t])
    
    X_integers.append(int_sequence)
    y_labels.append(label)

# Pad sequences (ensure they are all 200 length)
print("  Padding sequences...")
X_padded = sequence.pad_sequences(X_integers, maxlen=FULLLENGTH, padding='post', truncating='post')
y_final = np.array(y_labels)

# Invert labels (if needed per your original script logic)
y_final = 1 - y_final 

print(f"✓ Data encoded to integers. Shape: {X_padded.shape}")
print(f"  Total RAM usage for data: {X_padded.nbytes / (1024*1024):.2f} MB") 
# Note: 32GB has become ~200MB!

# ============================================================================

print("\n[10/12] Splitting Dataset...")

# Simple Numpy Split (No need for disk batching anymore!)
from sklearn.model_selection import train_test_split

# First split: Train vs Temp (Test + Val)
X_train, X_temp, y_train, y_temp = train_test_split(
    X_padded, y_final, test_size=0.30, random_state=42, stratify=y_final
)

# Second split: Val vs Test
X_val, X_test, y_val, y_test = train_test_split(
    X_temp, y_temp, test_size=0.50, random_state=42, stratify=y_temp
)

print(f"  Train: {len(X_train)}")
print(f"  Val:   {len(X_val)}")
print(f"  Test:  {len(X_test)}")

# Cleanup to ensure RAM is free
del allblocks, X_integers, X_padded
import gc
gc.collect()

# ============================================================================
print("\n[11/12] Building and Training LSTM (with Embedding Layer)...")

from tensorflow.keras.layers import Embedding

# Calculate Class Weights
class_weights = class_weight.compute_class_weight(
    'balanced',
    classes=np.unique(y_train),
    y=y_train
)
class_weights_dict = {i: class_weights[i] for i in range(len(class_weights))}

# Build Model
model = Sequential()

# LAYER 1: Frozen Embedding Layer
# This replaces the manual vector lookup
model.add(Embedding(
    input_dim=vocab_size,
    output_dim=embedding_dim,
    weights=[embedding_matrix], # Load your Word2Vec weights
    input_length=FULLLENGTH,
    trainable=False,            # Freeze it so we don't break the pre-trained weights
    mask_zero=True              # Tell LSTM to ignore 0-padding
))

# LAYER 2: LSTM
model.add(LSTM(NEURONS, dropout=DROPOUT, recurrent_dropout=DROPOUT))

# LAYER 3: Output
model.add(Dense(1, activation='sigmoid'))

model.compile(
    loss=f1_loss, # Using your custom loss
    optimizer=OPTIMIZER,
    metrics=[f1_metric, 'accuracy']
)

model.summary()

print("\nStarting Training (Fast Mode)...")

history = model.fit(
    X_train, y_train,
    epochs=EPOCHS,
    batch_size=BATCH_SIZE,
    validation_data=(X_val, y_val),
    class_weight=class_weights_dict,
    verbose=1
)
# ============================================================================
# Step 12: Save Model
# ============================================================================

print("="*70)
print("FINAL RESULTS (Test Set)")
print("="*70)
print(f"Accuracy:  {test_metrics[0]:.4f}")
print(f"Precision: {test_metrics[1]:.4f}")
print(f"Recall:    {test_metrics[2]:.4f}")
print(f"F1 Score:  {test_metrics[3]:.4f}")
print("="*70)

print(f"\nSaving model to {OUTPUT_MODEL}...")
model.save(OUTPUT_MODEL)

# Save test data (save as numpy arrays to save space)
print("Saving test data...")
np.save('sql_dataset_finaltest_X.npy', X_finaltest)
np.save('sql_dataset_finaltest_Y.npy', y_finaltest)

print("✓ Model saved!")

# Calculate total time
total_time = time.time() - start_time
print(f"\n✓ COMPLETE! Total time: {total_time/60:.1f} minutes")

print(f"\nFiles created:")
print(f"  - {OUTPUT_MODEL}")
print(f"  - sql_dataset_finaltest_X.npy")
print(f"  - sql_dataset_finaltest_Y.npy")

# Clean up remaining memmap files
print("\nCleaning up temporary files...")
for f in ['val_X.npy', 'test_X.npy']:
    if os.path.exists(f):
        os.remove(f)
        print(f"  Removed {f}")

# Download files (if in Colab)
try:
    from google.colab import files
    print("\nDownloading files...")
    files.download(OUTPUT_MODEL)
    files.download('sql_dataset_finaltest_X.npy')
    files.download('sql_dataset_finaltest_Y.npy')
    print("✓ Files downloaded!")
except:
    print("\nFiles saved locally (not in Colab)")

print("\n" + "="*70)
print("Training complete! Model ready to use.")
print("="*70)
