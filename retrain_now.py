"""
Retrain Word2Vec Model - Quick and Simple
Uses existing corpus to create new compatible model
"""

import time
from gensim.models import Word2Vec

print("="*70)
print("Retraining Word2Vec Model")
print("="*70)

# Same parameters as original
MINCOUNT = 10
ITERATIONS = 100
VECTOR_SIZE = 200
MODE = "withString"

CORPUS_FILE = f"Code/w2v/pythontraining_{MODE}_X"
OUTPUT_MODEL = f"Code/w2v/word2vec_{MODE}{MINCOUNT}-{ITERATIONS}-{VECTOR_SIZE}_NEW.model"

print(f"\nParameters (same as original):")
print(f"  - Min count: {MINCOUNT}")
print(f"  - Iterations: {ITERATIONS}")
print(f"  - Vector size: {VECTOR_SIZE}")

print(f"\nLoading corpus: {CORPUS_FILE}")
start = time.time()

sentences = []
with open(CORPUS_FILE, 'r', encoding='utf-8', errors='ignore') as f:
    for i, line in enumerate(f):
        if i % 100000 == 0 and i > 0:
            print(f"  Loaded {i:,} lines...")
        tokens = line.strip().split()
        if tokens:
            sentences.append(tokens)

print(f"✓ Loaded {len(sentences):,} sentences ({time.time()-start:.1f}s)")

print(f"\nTraining model...")
train_start = time.time()

model = Word2Vec(
    sentences=sentences,
    vector_size=VECTOR_SIZE,
    min_count=MINCOUNT,
    workers=4,
    epochs=ITERATIONS,
    window=5,
    sg=0,
    seed=42
)

print(f"✓ Training complete ({time.time()-train_start:.1f}s)")
print(f"  Vocabulary: {len(model.wv):,} tokens")

print(f"\nSaving: {OUTPUT_MODEL}")
model.save(OUTPUT_MODEL)

# Also save just vectors
vectors_file = OUTPUT_MODEL.replace('.model', '.wordvectors')
model.wv.save(vectors_file)
print(f"Saving: {vectors_file}")

print(f"\nTesting (examples from thesis)...")
for word in ["if", "count", "split", "x", "+"]:
    if word in model.wv:
        similar = model.wv.most_similar(word, topn=3)
        print(f"  {word}: {[w for w, s in similar]}")

print(f"\n✓ DONE! Total time: {time.time()-start:.1f}s")
print(f"\nNew model: {OUTPUT_MODEL}")
print(f"Vectors only: {vectors_file}")
