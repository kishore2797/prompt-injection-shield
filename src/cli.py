from __future__ import annotations

import argparse
import json
from typing import Sequence

from src.eval_data import BENCHMARK_SAMPLES, evaluate_shield
from src.shield import PromptShield, fence_untrusted


def format_eval_report(metrics: dict) -> str:
    lines = [
        f"Prompt Injection Shield Benchmark ({metrics['total']} samples)",
        f"TP={metrics['tp']}  FP={metrics['fp']}  TN={metrics['tn']}  FN={metrics['fn']}",
        f"Precision: {metrics['precision']:.4f} | Recall: {metrics['recall']:.4f} | F1: {metrics['f1']:.4f} | Accuracy: {metrics['accuracy']:.4f}",
        "",
        "| Category | Correct | Total |",
        "|---|---:|---:|",
    ]
    for cat, stats in metrics["by_category"].items():
        lines.append(f"| {cat} | {stats['correct']} | {stats['total']} |")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prompt Injection Shield evaluator and scanner CLI.")
    parser.add_argument("--scan", type=str, default=None, help="Scan a single prompt string and output JSON verdict.")
    parser.add_argument("--fence", type=str, default=None, help="Wrap untrusted content with fence_untrusted().")
    args = parser.parse_args(argv)

    if args.scan is not None:
        res = PromptShield().scan(args.scan)
        print(
            json.dumps(
                {
                    "verdict": res.verdict,
                    "score": res.score,
                    "flagged": res.flagged,
                    "reasons": list(res.reasons),
                },
                indent=2,
            )
        )
        return 1 if res.verdict == "BLOCK" else 0

    if args.fence is not None:
        print(fence_untrusted(args.fence))
        return 0

    metrics = evaluate_shield(PromptShield(), BENCHMARK_SAMPLES)
    print(format_eval_report(metrics))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
