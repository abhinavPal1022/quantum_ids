from __future__ import annotations

import argparse
import math
import re
from pathlib import Path


SUSPICIOUS_PATTERNS = [
    re.compile(r"(?i)\b(powershell|cmd\.exe|cmd /c|bash -c|sh -c|perl -e|python -c|eval\(|exec\()\b"),
    re.compile(r"(?i)(rm\s+-rf|mkfs|dd if=|chmod\s+777|netsh advfirewall|attrib\s+\+h\s+\+s)"),
    re.compile(r"(?i)(curl\s+http|wget\s+http|\bbase64\s+-d\b|openssl enc|cryptominer|xor\s+payload)"),
]


def compute_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    frequencies = [0] * 256
    for byte in data:
        frequencies[byte] += 1
    entropy = 0.0
    length = len(data)
    for count in frequencies:
        if count == 0:
            continue
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy


def analyze_file(file_path: Path) -> dict:
    data = file_path.read_bytes()
    text = data.decode("utf-8", errors="ignore")

    suspicious_hits = []
    for pattern in SUSPICIOUS_PATTERNS:
        matches = pattern.findall(text)
        if matches:
            suspicious_hits.append(pattern.pattern)

    high_entropy = compute_entropy(data)
    if high_entropy >= 7.5:
        suspicious_hits.append("high_entropy_payload")

    repeating_sequences = len(re.findall(r"(.)\1{7,}", text))
    if repeating_sequences:
        suspicious_hits.append("repeating_sequence_pattern")

    base64_like = len(re.findall(r"(?:[A-Za-z0-9+/]{40,}={0,2})", text))
    if base64_like:
        suspicious_hits.append("encoded_payload_blob")

    entropy_component = min(100.0, (high_entropy / 8.0) * 35.0)
    pattern_component = min(100.0, len(suspicious_hits) * 12.0)
    telemetry_component = min(100.0, (len(data) / 50000.0) * 10.0)

    quantum_score = round(entropy_component + pattern_component + telemetry_component, 2)
    quantum_coherence = round(min(1.0, (quantum_score / 100.0) * 0.9 + 0.1), 3)

    verdict = "intrusion detected" if quantum_score >= 40.0 else "clean file"

    return {
        "path": str(file_path),
        "size_bytes": len(data),
        "entropy": round(high_entropy, 3),
        "suspicious_hits": suspicious_hits,
        "quantum_score": quantum_score,
        "quantum_coherence": quantum_coherence,
        "verdict": verdict,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Quantum Intrusion Detection System (QIDS) using entropy, pattern matching, and simulated quantum coherence."
    )
    parser.add_argument("file", type=Path, help="Path to the file to scan")
    parser.add_argument("--threshold", type=float, default=40.0, help="Detection score threshold (default: 40)")
    parser.add_argument("--json", action="store_true", help="Output results in JSON")
    args = parser.parse_args()

    if not args.file.exists():
        raise SystemExit(f"Error: file not found: {args.file}")

    result = analyze_file(args.file)

    if float(result["quantum_score"]) < args.threshold:
        result["verdict"] = "clean file"
    else:
        result["verdict"] = "intrusion detected"

    if args.json:
        import json

        print(json.dumps(result, indent=2))
        return

    print("Quantum Intrusion Detection Report")
    print("-" * 40)
    print(f"File: {result['path']}")
    print(f"Size: {result['size_bytes']} bytes")
    print(f"Entropy: {result['entropy']:.3f}")
    print(f"Quantum score: {result['quantum_score']:.2f}")
    print(f"Quantum coherence: {result['quantum_coherence']:.3f}")
    print(f"Verdict: {result['verdict']}")

    if result["suspicious_hits"]:
        print("Indicators:")
        for hit in result["suspicious_hits"]:
            print(f"- {hit}")
    else:
        print("Indicators: none detected")


if __name__ == "__main__":
    main()

