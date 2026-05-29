# Quantum Intrusion Detection System

A lightweight Python CLI prototype that scans a file for intrusion-like indicators using:

- byte entropy analysis
- suspicious command and payload pattern matching
- encoded blob detection
- simulated quantum coherence scoring

## Usage

Run the detector on a file:

```bash
python quantum_intrusion_detection.py sample_safe.txt
```

Use JSON output:

```bash
python quantum_intrusion_detection.py sample_intrusion.txt --json
```

Adjust the threshold:

```bash
python quantum_intrusion_detection.py sample_intrusion.txt --threshold 30
```
