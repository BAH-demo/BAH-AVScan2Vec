import argparse
import json
import sys

from .classifier import FalsePositiveClassifier
from .training_data import TrainingDataGenerator


def main():
    parser = argparse.ArgumentParser(
        description="False positive classifier for vulnerability scan results"
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    classify_parser = subparsers.add_parser("classify", help="Classify findings as TP/FP")
    classify_parser.add_argument("input", help="Input JSON/JSONL file with vulnerability data")
    classify_parser.add_argument("--output", default=None, help="Output file path")
    classify_parser.add_argument("--threshold", type=float, default=0.5, help="FP confidence threshold")

    gen_parser = subparsers.add_parser("generate", help="Generate synthetic training data")
    gen_parser.add_argument("output", help="Output file path")
    gen_parser.add_argument("--num-samples", type=int, default=1000, help="Number of samples to generate")
    gen_parser.add_argument("--seed", type=int, default=None, help="Random seed")

    args = parser.parse_args()

    if args.command == "classify":
        classifier = FalsePositiveClassifier(threshold=args.threshold)
        vulns = []
        with open(args.input, "r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                vulns.append(json.loads(line))

        results = classifier.classify_batch(vulns)

        fp_count = sum(1 for r in results if r.is_false_positive)
        tp_count = len(results) - fp_count

        print(f"[+] Classified {len(results)} findings:")
        print(f"    True positives:  {tp_count}")
        print(f"    False positives: {fp_count}")
        print(f"    FP rate:         {fp_count / len(results):.1%}")

        output_data = []
        for r in results:
            output_data.append({
                "cve_id": r.cve_id,
                "is_false_positive": r.is_false_positive,
                "confidence": r.confidence,
                "reasoning": r.reasoning,
            })

        if args.output:
            with open(args.output, "w") as f:
                json.dump(output_data, f, indent=2)
            print(f"\n[+] Results written to {args.output}")
        else:
            print("\n[+] Results:")
            for item in output_data:
                label = "FP" if item["is_false_positive"] else "TP"
                print(f"    {item['cve_id']:20s} [{label}] confidence={item['confidence']:.4f}")
                for reason in item["reasoning"]:
                    print(f"      - {reason}")

    elif args.command == "generate":
        generator = TrainingDataGenerator(seed=args.seed)
        count = generator.generate_to_file(args.output, args.num_samples)
        print(f"[+] Generated {count} synthetic training samples to {args.output}")

    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
