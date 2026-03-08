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
# Step 8: Split and Encode Dataset
# ============================================================================

print("\n[9/12] Splitting dataset (70/15/15)...")

keys = list(range(len(allblocks)))
random.shuffle(keys)

cutoff = round(0.7 * len(keys))
cutoff2 = round(0.85 * len(keys))

keystrain = keys[:cutoff]
keystest = keys[cutoff:cutoff2]
keysfinaltest = keys[cutoff2:]

print(f"  Train: {len(keystrain):,}")
print(f"  Validation: {len(keystest):,}")
print(f"  Test: {len(keysfinaltest):,}")

print("\nEncoding samples with Word2Vec...")
print("Using disk-based storage to prevent RAM overflow...")
encode_start = time.time()

# Save samples to disk first to free RAM
print("  Saving samples to disk...")
with open('allblocks.pkl', 'wb') as f:
    pickle.dump(allblocks, f)
del allblocks
import gc
gc.collect()

print("  Encoding and saving to disk in batches...")

def encode_and_save_batch(keys, batch_name):
    """Encode samples in batches and save to disk"""
    BATCH_SIZE = 10000
    num_batches = (len(keys) + BATCH_SIZE - 1) // BATCH_SIZE
    
    batch_files = []
    
    # Load allblocks from disk
    with open('allblocks.pkl', 'rb') as f:
        allblocks = pickle.load(f)
    
    for batch_idx in range(num_batches):
        start_idx = batch_idx * BATCH_SIZE
        end_idx = min((batch_idx + 1) * BATCH_SIZE, len(keys))
        batch_keys = keys[start_idx:end_idx]
        
        print(f"    {batch_name} batch {batch_idx+1}/{num_batches}: {start_idx:,}-{end_idx:,}")
        
        X_batch = []
        Y_batch = []
        
        for k in batch_keys:
            block = allblocks[k]
            code = block[0]
            tokens = myutils.getTokens(code)
            
            vectorlist = []
            for t in tokens:
                if t in word_vectors and t != " ":
                    vectorlist.append(word_vectors[t])
            
            X_batch.append(vectorlist)
            Y_batch.append(block[1])
        
        # Save batch to disk
        batch_file = f'{batch_name}_batch_{batch_idx}.pkl'
        with open(batch_file, 'wb') as f:
            pickle.dump((X_batch, Y_batch), f)
        batch_files.append(batch_file)
        
        # Clear batch from memory
        del X_batch, Y_batch
        gc.collect()
    
    del allblocks
    gc.collect()
    
    return batch_files

# Encode each dataset
train_files = encode_and_save_batch(keystrain, 'train')
val_files = encode_and_save_batch(keystest, 'val')
test_files = encode_and_save_batch(keysfinaltest, 'test')

encode_time = time.time() - encode_start
print(f"✓ Encoding complete ({encode_time:.1f}s)")
print(f"  Train batches: {len(train_files)}")
print(f"  Val batches: {len(val_files)}")
print(f"  Test batches: {len(test_files)}")

# ============================================================================
# Step 9: Prepare Data for LSTM
# ============================================================================

print("\n[10/12] Preparing data for LSTM...")
print("Processing batches and saving to memory-mapped files...")

def load_pad_and_save_to_memmap(batch_files, name, total_samples):
    """Load batches, pad, and save to memory-mapped file to avoid RAM overflow"""
    
    # Create memory-mapped file for X data
    X_memmap_file = f'{name}_X.npy'
    Y_list = []
    
    # First pass: collect Y labels and determine total size
    print(f"  Collecting {name} labels...")
    for batch_file in batch_files:
        with open(batch_file, 'rb') as f:
            _, Y_batch = pickle.load(f)
        Y_list.extend(Y_batch)
    
    Y_final = np.array(Y_list)
    del Y_list
    gc.collect()
    
    # Create memory-mapped array for X
    X_memmap = np.memmap(X_memmap_file, dtype='float32', mode='w+', 
                         shape=(total_samples, FULLLENGTH, 200))
    
    # Second pass: load, pad, and write to memmap
    print(f"  Processing {name} batches...")
    current_idx = 0
    
    for i, batch_file in enumerate(batch_files):
        print(f"    {name} batch {i+1}/{len(batch_files)}...")
        
        with open(batch_file, 'rb') as f:
            X_batch, _ = pickle.load(f)
        
        # Pad this batch
        X_batch_obj = np.array(X_batch, dtype=object)
        X_batch_padded = sequence.pad_sequences(X_batch_obj, maxlen=FULLLENGTH, dtype='float32')
        
        # Write to memmap
        batch_size = len(X_batch_padded)
        X_memmap[current_idx:current_idx+batch_size] = X_batch_padded
        current_idx += batch_size
        
        # Clean up
        del X_batch, X_batch_obj, X_batch_padded
        gc.collect()
        
        # Remove batch file
        os.remove(batch_file)
    
    # Flush memmap to disk and reopen in read mode
    X_memmap.flush()
    del X_memmap
    gc.collect()
    
    # Reopen in read-only mode for training
    X_memmap = np.memmap(X_memmap_file, dtype='float32', mode='r', 
                         shape=(total_samples, FULLLENGTH, 200))
    
    print(f"  ✓ {name} data saved to {X_memmap_file}")
    
    return X_memmap, Y_final

# Process each dataset
print("\nPreparing training set...")
X_train, y_train = load_pad_and_save_to_memmap(train_files, "train", len(keystrain))

print("\nPreparing validation set...")
X_test, y_test = load_pad_and_save_to_memmap(val_files, "val", len(keystest))

print("\nPreparing test set...")
X_finaltest, y_finaltest = load_pad_and_save_to_memmap(test_files, "test", len(keysfinaltest))

# Flip labels (0=vulnerable, 1=safe → 1=vulnerable, 0=safe)
y_train = 1 - y_train
y_test = 1 - y_test
y_finaltest = 1 - y_finaltest

print(f"\n✓ Data prepared:")
print(f"  Train: {X_train.shape} - Vulnerable: {y_train.sum():,} ({100*y_train.mean():.1f}%)")
print(f"  Val: {X_test.shape} - Vulnerable: {y_test.sum():,} ({100*y_test.mean():.1f}%)")
print(f"  Test: {X_finaltest.shape} - Vulnerable: {y_finaltest.sum():,} ({100*y_finaltest.mean():.1f}%)")

# Clean up disk
os.remove('allblocks.pkl')
gc.collect()

# ============================================================================
# Step 10: Build and Train LSTM
# ============================================================================

print("\n[11/12] Building and training LSTM...")

# Check memory before training
mem = psutil.virtual_memory()
print(f"Memory before training: {mem.percent:.1f}% used ({mem.available/(1024**3):.1f} GB available)")

# Define F1 loss and metric
def f1_loss(y_true, y_pred):
    tp = K.sum(K.cast(y_true*y_pred, 'float'), axis=0)
    fp = K.sum(K.cast((1-y_true)*y_pred, 'float'), axis=0)
    fn = K.sum(K.cast(y_true*(1-y_pred), 'float'), axis=0)
    
    p = tp / (tp + fp + K.epsilon())
    r = tp / (tp + fn + K.epsilon())
    
    f1 = 2*p*r / (p+r+K.epsilon())
    f1 = tf.where(tf.math.is_nan(f1), tf.zeros_like(f1), f1)
    return 1 - K.mean(f1)

def f1_metric(y_true, y_pred):
    def recall(y_true, y_pred):
        y_true = K.cast(y_true, 'float32')
        true_positives = K.sum(K.round(K.clip(y_true * y_pred, 0, 1)))
        possible_positives = K.sum(K.round(K.clip(y_true, 0, 1)))
        return true_positives / (possible_positives + K.epsilon())
    
    def precision(y_true, y_pred):
        y_true = K.cast(y_true, 'float32')
        true_positives = K.sum(K.round(K.clip(y_true * y_pred, 0, 1)))
        predicted_positives = K.sum(K.round(K.clip(y_pred, 0, 1)))
        return true_positives / (predicted_positives + K.epsilon())
    
    p = precision(y_true, y_pred)
    r = recall(y_true, y_pred)
    return 2*((p*r)/(p+r+K.epsilon()))

# Build model
model = Sequential([
    LSTM(NEURONS, dropout=DROPOUT, recurrent_dropout=DROPOUT, 
         input_shape=(FULLLENGTH, 200)),
    Dense(1, activation='sigmoid')
])

model.compile(
    loss=f1_loss,
    optimizer=OPTIMIZER,
    metrics=[f1_metric, 'accuracy']
)

print("\nModel Summary:")
model.summary()

# Calculate class weights
class_weights = class_weight.compute_class_weight(
    'balanced',
    classes=np.unique(y_train),
    y=y_train
)
class_weights_dict = {i: class_weights[i] for i in range(len(class_weights))}

print(f"\nClass weights: {class_weights_dict}")
print(f"\nTraining for {EPOCHS} epochs...")
print("This will take 30-60 minutes on T4 GPU")
print("Using custom data generator to prevent RAM overflow\n")

train_start = time.time()

# Create custom data generator that reads from memmap in batches
class MemmapDataGenerator(keras.utils.Sequence):
    """Custom generator that reads from memory-mapped files in batches"""
    
    def __init__(self, X_memmap, y, batch_size, shuffle=True):
        self.X_memmap = X_memmap
        self.y = y
        self.batch_size = batch_size
        self.shuffle = shuffle
        self.indices = np.arange(len(y))
        if self.shuffle:
            np.random.shuffle(self.indices)
    
    def __len__(self):
        return int(np.ceil(len(self.y) / self.batch_size))
    
    def __getitem__(self, idx):
        # Get batch indices
        start_idx = idx * self.batch_size
        end_idx = min((idx + 1) * self.batch_size, len(self.y))
        batch_indices = self.indices[start_idx:end_idx]
        
        # Load batch from memmap (only loads this batch into RAM)
        X_batch = np.array(self.X_memmap[batch_indices])
        y_batch = self.y[batch_indices]
        
        return X_batch, y_batch
    
    def on_epoch_end(self):
        if self.shuffle:
            np.random.shuffle(self.indices)

print("Creating data generators...")

train_generator = MemmapDataGenerator(X_train, y_train, BATCH_SIZE, shuffle=True)
val_generator = MemmapDataGenerator(X_test, y_test, BATCH_SIZE, shuffle=False)

print(f"✓ Generators created")
print(f"  Train batches: {len(train_generator)}")
print(f"  Val batches: {len(val_generator)}")
print(f"\nStarting training...\n")

# Train using generators
# Note: workers and use_multiprocessing removed for TensorFlow 2.16+
history = model.fit(
    train_generator,
    epochs=EPOCHS,
    class_weight=class_weights_dict,
    validation_data=val_generator,
    verbose=1
)

train_time = time.time() - train_start
print(f"\n✓ Training complete! ({train_time/60:.1f} minutes)")

# Clear training data from memory before evaluation
print("\nClearing training data from memory...")
del X_train
gc.collect()
tf.keras.backend.clear_session()

# Clean up training memmap file
if os.path.exists('train_X.npy'):
    os.remove('train_X.npy')
    print("  Removed train_X.npy to free disk space")

# ============================================================================
# Step 11: Evaluate Model
# ============================================================================

print("\n[12/12] Evaluating model...\n")

def evaluate_model_with_generator(X_memmap, y, dataset_name):
    """Evaluate using generator to avoid loading all data into RAM"""
    # Create generator for prediction
    eval_generator = MemmapDataGenerator(X_memmap, y, BATCH_SIZE, shuffle=False)
    
    # Predict in batches
    print(f"  Predicting on {dataset_name}...")
    y_pred_probs = model.predict(eval_generator, verbose=0)
    y_pred = (y_pred_probs > 0.5).astype(int).flatten()
    
    accuracy = accuracy_score(y, y_pred)
    precision = precision_score(y, y_pred, zero_division=0)
    recall = recall_score(y, y_pred, zero_division=0)
    f1 = f1_score(y, y_pred, zero_division=0)
    
    print(f"\n{dataset_name} Set:")
    print(f"  Accuracy:  {accuracy:.4f}")
    print(f"  Precision: {precision:.4f}")
    print(f"  Recall:    {recall:.4f}")
    print(f"  F1 Score:  {f1:.4f}\n")
    
    return accuracy, precision, recall, f1

# Note: X_train was already deleted to save memory
print("Evaluating on validation and test sets...")
val_metrics = evaluate_model_with_generator(X_test, y_test, "Validation")
test_metrics = evaluate_model_with_generator(X_finaltest, y_finaltest, "Final Test")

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
