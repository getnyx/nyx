#!/usr/bin/env python3
"""Train a CPU review model from explicitly assigned Nyx review exports.

Pass schema-version 1 exports to --train and --validation. All scans from an
incident family must stay in the same split. Validation selects the head
architectures. The reported validation metrics are model-selection metrics.
"""

import argparse
from dataclasses import dataclass
import json
import math
from pathlib import Path
import re
import tempfile

import torch
from torch import Tensor, nn
from torch.nn.utils.rnn import pad_sequence


SCHEMA_VERSION = 1
FEATURE_COUNT = 6
FINDING_LABELS = ("keep", "promote", "demote")
GROUP_LABELS = ("keep", "increase", "critical")
CLASS_COUNT = 3
MIN_TRAIN_PER_CLASS = 2
MIN_VALIDATION_PER_CLASS = 1
MAX_PARAMETER_MAGNITUDE = 1_000_000  # Mirrors the Nyx model loader.
DTYPE = torch.float64


@dataclass(frozen=True)
class FindingExample:
    features: Tensor
    label: int


@dataclass(frozen=True)
class GroupExample:
    members: Tensor
    context: Tensor
    summary: Tensor
    label: int


@dataclass(frozen=True)
class ReviewedScan:
    family: str
    digest: str
    finding: list[FindingExample]
    group: list[GroupExample]


def number(value):
    if type(value) not in (int, float) or not math.isfinite(value):
        raise ValueError("expected a finite number")
    return float(value)


def feature_vector(values):
    if not isinstance(values, list) or len(values) != FEATURE_COUNT:
        raise ValueError(f"expected {FEATURE_COUNT} features")
    return torch.tensor([number(value) for value in values], dtype=DTYPE)


def class_label(value):
    if type(value) is not int or not 0 <= value < CLASS_COUNT:
        raise ValueError(f"expected an integer label in 0..{CLASS_COUNT - 1}")
    return value


def finding_example(row):
    return FindingExample(feature_vector(row["features"]), class_label(row["label"]))


def group_example(row):
    rows = row["members"]
    if not isinstance(rows, list) or not 2 <= len(rows) <= 4:
        raise ValueError("expected two to four group members")
    members = torch.stack([feature_vector(member) for member in rows])
    weights = row["affinity"]
    if not isinstance(weights, list) or len(weights) != len(members):
        raise ValueError("affinity must have one row per group member")
    if any(not isinstance(row, list) or len(row) != len(members) for row in weights):
        raise ValueError("affinity must be square")
    weights = [[number(value) for value in row] for row in weights]
    if any(not 0 <= value <= 1 for row in weights for value in row):
        raise ValueError("affinity weights must be in [0, 1]")
    for index, weights_row in enumerate(weights):
        if weights_row[index] != 0:
            raise ValueError("affinity diagonal must be zero")
        if any(value != weights[column][index] for column, value in enumerate(weights_row)):
            raise ValueError("affinity must be symmetric")

    affinity = torch.tensor(weights, dtype=DTYPE)
    maximum_weight = affinity.amax(dim=1, keepdim=True)
    scaled_affinity = affinity / torch.where(maximum_weight > 0, maximum_weight, 1)
    neighbor_weight = scaled_affinity.sum(dim=1, keepdim=True)
    divisor = torch.where(neighbor_weight > 0, neighbor_weight, 1)
    neighbor_features = (scaled_affinity / divisor) @ members
    context = torch.cat((members, neighbor_features), dim=1)
    return GroupExample(members, context, feature_vector(row["summary"]), class_label(row["label"]))


def read_examples(payload, key, parse_row):
    rows = payload.get(key)
    if not isinstance(rows, list):
        raise ValueError(f"{key} must be an array")
    examples = []
    for index, row in enumerate(rows):
        try:
            if not isinstance(row, dict):
                raise ValueError("expected an object")
            examples.append(parse_row(row))
        except (ValueError, KeyError, OverflowError) as exc:
            raise ValueError(f"{key}[{index}]: {exc}") from exc
    return examples


def read_scan(path):
    try:
        with path.open(encoding="utf-8") as handle:
            payload = json.load(handle)
        if not isinstance(payload, dict):
            raise ValueError("expected a review export object")
        version = payload.get("schema_version")
        if type(version) is not int or version != SCHEMA_VERSION:
            raise ValueError(f"expected review export schema_version {SCHEMA_VERSION}")
        family = payload.get("incident_family")
        if not isinstance(family, str) or not family.strip():
            raise ValueError("incident_family must be a nonempty string")
        digest = payload.get("scan_blake3")
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ValueError("scan_blake3 must be a lowercase 64-digit hex digest")
        return ReviewedScan(
            family.strip(),
            digest,
            read_examples(payload, "finding", finding_example),
            read_examples(payload, "group", group_example),
        )
    except ValueError as exc:
        raise ValueError(f"{path}: {exc}") from exc


def make_network(widths, *, activate_final=False):
    modules = []
    for index, (input_width, output_width) in enumerate(zip(widths, widths[1:])):
        modules.append(nn.Linear(input_width, output_width, dtype=DTYPE))
        if index < len(widths) - 2 or activate_final:
            modules.append(nn.ReLU())
    return nn.Sequential(*modules)


def export_network(network):
    return {"layers": [
        {"weights": layer.weight.detach().tolist(), "bias": layer.bias.detach().tolist()}
        for layer in network if isinstance(layer, nn.Linear)
    ]}


class FindingModel(nn.Module):
    def __init__(self, hidden):
        super().__init__()
        self.network = make_network((FEATURE_COUNT, *hidden, CLASS_COUNT))

    def forward(self, examples):
        return self.network(torch.stack([example.features for example in examples]))

    def export(self):
        return export_network(self.network)


class GroupModel(nn.Module):
    def __init__(self, architecture, embedding, hidden):
        super().__init__()
        self.architecture = architecture
        self.member_field = "context" if architecture == "context_gnn" else "members"
        member_width = 2 * FEATURE_COUNT if architecture == "context_gnn" else FEATURE_COUNT
        self.encoder = make_network((member_width, *embedding), activate_final=True)
        combined_width = 2 * embedding[-1] + FEATURE_COUNT
        self.classifier = make_network((combined_width, *hidden, CLASS_COUNT))

    def forward(self, examples):
        members = [getattr(example, self.member_field) for example in examples]
        lengths = torch.tensor([len(group) for group in members])
        padded_members = pad_sequence(members, batch_first=True)
        mask = torch.arange(padded_members.shape[1]) < lengths[:, None]
        projected = self.encoder(padded_members)
        mean = projected.masked_fill(~mask[:, :, None], 0).sum(dim=1) / lengths[:, None]
        maximum = projected.masked_fill(~mask[:, :, None], -torch.inf).amax(dim=1)
        summary = torch.stack([example.summary for example in examples])
        return self.classifier(torch.cat((mean, maximum, summary), dim=1))

    def export(self):
        return {
            "architecture": self.architecture,
            "encoder": export_network(self.encoder),
            "classifier": export_network(self.classifier),
        }


def metrics(labels, predictions):
    confusion = torch.bincount(
        CLASS_COUNT * labels + predictions, minlength=CLASS_COUNT ** 2,
    ).reshape(CLASS_COUNT, CLASS_COUNT)
    correct = confusion.diag()
    return {
        "accuracy": correct.sum().item() / len(labels),
        "balanced_accuracy": (correct.double() / confusion.sum(dim=1)).mean().item(),
        "confusion_matrix": confusion.tolist(),
    }


def score_threshold(labels, logits, threshold):
    probabilities = logits.softmax(dim=1)
    confidence, predictions = probabilities.max(dim=1)
    unique_winner = (probabilities == confidence[:, None]).sum(dim=1) == 1
    selected = (confidence >= threshold) & unique_winner
    counts = []
    for index in range(CLASS_COUNT):
        accepted = selected & (predictions == index)
        emitted = accepted.sum().item()
        correct = (accepted & (labels == index)).sum().item()
        counts.append({"accepts": emitted, "correct": correct,
                       "precision": correct / emitted if emitted else None})
    return {"threshold": threshold, "abstentions": (~selected).sum().item(), "by_class": counts}


def fit(model, train, validation, train_labels, validation_labels, train_counts, args):
    batch_generator = torch.Generator().manual_seed(args.seed)
    optimizer = torch.optim.Adam(model.parameters(), lr=args.learning_rate)
    class_weights = len(train) / (CLASS_COUNT * train_counts.to(DTYPE))
    for _ in range(args.epochs):
        order = torch.randperm(len(train), generator=batch_generator)
        for indices in order.split(args.batch_size):
            predictions = model([train[index] for index in indices.tolist()])
            loss = nn.functional.cross_entropy(predictions, train_labels[indices], weight=class_weights)
            if not torch.isfinite(loss):
                return None
            optimizer.zero_grad(set_to_none=True)
            loss.backward()
            optimizer.step()

    if any(not (parameter.detach().abs() <= MAX_PARAMETER_MAGNITUDE).all() for parameter in model.parameters()):
        return None
    model.eval()
    with torch.inference_mode():
        logits = torch.cat([
            model(validation[start:start + args.batch_size])
            for start in range(0, len(validation), args.batch_size)
        ])
        validation_loss = nn.functional.cross_entropy(logits, validation_labels)
        if not torch.isfinite(validation_loss):
            return None
        result = metrics(validation_labels, logits.argmax(dim=1))
        result["cross_entropy"] = validation_loss.item()
        result["at_score_threshold"] = score_threshold(validation_labels, logits, args.score_threshold)
        return result


def train_head(make_model, settings, label_names, train, validation, args):
    train_labels = torch.tensor([row.label for row in train], dtype=torch.long)
    validation_labels = torch.tensor([row.label for row in validation], dtype=torch.long)
    train_counts = torch.bincount(train_labels, minlength=CLASS_COUNT)
    validation_counts = torch.bincount(validation_labels, minlength=CLASS_COUNT)
    report = {
        "labels": list(label_names),
        "training_class_counts": dict(zip(label_names, train_counts.tolist())),
        "validation_class_counts": dict(zip(label_names, validation_counts.tolist())),
        "candidates": [],
    }
    if train_counts.min().item() < MIN_TRAIN_PER_CLASS or validation_counts.min().item() < MIN_VALIDATION_PER_CLASS:
        report["status"] = "insufficient_label_coverage"
        return None, report

    report["always_keep_validation"] = metrics(validation_labels, torch.zeros_like(validation_labels))
    best_score = None
    selected_model = None
    for config in settings:
        torch.manual_seed(args.seed)
        model = make_model(**config)
        result = fit(model, train, validation, train_labels, validation_labels, train_counts, args)
        candidate = {"settings": config}
        report["candidates"].append(candidate)
        if result is None:
            candidate["status"] = "invalid_training_result"
            continue
        candidate["validation"] = result
        score = (result["balanced_accuracy"], -result["cross_entropy"])
        if best_score is None or score > best_score:
            best_score = score
            selected_model = model
            report["selected_settings"] = config

    report["status"] = "no_valid_model" if selected_model is None else "trained"
    return selected_model, report


def flatten(scans, head):
    return [example for scan in scans for example in getattr(scan, head)]


def fit_review_model(train, validation, args):
    artifact = {"schema_version": SCHEMA_VERSION}
    report = {
        "schema_version": SCHEMA_VERSION,
        "training_split": {"scans": len(train), "families": sorted({scan.family for scan in train})},
        "validation_split": {"scans": len(validation), "families": sorted({scan.family for scan in validation})},
        "training": {
            "device": "cpu",
            "dtype": "float64",
            "torch_version": torch.__version__,
            "seed": args.seed,
            "epochs": args.epochs,
            "batch_size": args.batch_size,
            "optimizer": "Adam",
            "learning_rate": args.learning_rate,
            "class_weighting": "inverse_frequency",
            "minimum_training_examples_per_class": MIN_TRAIN_PER_CLASS,
            "minimum_validation_examples_per_class": MIN_VALIDATION_PER_CLASS,
            "validation_decision": "argmax",
            "score_threshold_diagnostics": "softmax only; native evidence conditions apply separately",
            "selection_order": ["highest_validation_balanced_accuracy", "lowest_validation_cross_entropy"],
        },
        "heads": {},
    }
    finding_settings = [{"hidden": hidden} for hidden in ((), (12,), (16, 8))]
    group_settings = [
        {"architecture": architecture, "embedding": (12, 8), "hidden": (12,)}
        for architecture in ("deep_sets", "context_gnn")
    ]
    for head, model, settings, names in (
        ("finding", FindingModel, finding_settings, FINDING_LABELS),
        ("group", GroupModel, group_settings, GROUP_LABELS),
    ):
        trained_model, head_report = train_head(
            model, settings, names, flatten(train, head), flatten(validation, head), args,
        )
        report["heads"][head] = head_report
        if trained_model is not None:
            artifact[head] = trained_model.export()
    return artifact, report


def write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False)
    temporary_path = Path(temporary.name)
    try:
        with temporary as handle:
            json.dump(payload, handle, allow_nan=False, indent=2)
            handle.write("\n")
        temporary_path.replace(path)
    finally:
        temporary_path.unlink(missing_ok=True)


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", type=Path, action="extend", nargs="+", required=True, help="review exports for fitting")
    parser.add_argument(
        "--validation", type=Path, action="extend", nargs="+", required=True, help="review exports for selection",
    )
    parser.add_argument("--output", type=Path, required=True, help="path to the Nyx review model JSON")
    parser.add_argument("--diagnostics", type=Path, help="path for diagnostics (defaults to stdout)")
    parser.add_argument("--epochs", type=int, default=50)
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--learning-rate", type=float, default=0.005)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--score-threshold", type=float, default=0.8)
    args = parser.parse_args()
    if args.epochs <= 0 or args.batch_size <= 0:
        parser.error("--epochs and --batch-size must be positive")
    if not math.isfinite(args.learning_rate) or args.learning_rate <= 0:
        parser.error("--learning-rate must be positive and finite")
    if not 0 <= args.seed < 2 ** 64:
        parser.error("--seed must be an unsigned 64-bit integer")
    if not 0.5 <= args.score_threshold <= 1:
        parser.error("--score-threshold must be between 0.5 and 1")
    return parser, args


def main():
    parser, args = parse_args()
    try:
        paths = [*args.train, *args.validation, args.output]
        if args.diagnostics is not None:
            paths.append(args.diagnostics)
        if len({path.resolve() for path in paths}) != len(paths):
            raise ValueError("training, validation, model and diagnostics must use distinct files")

        train = [read_scan(path) for path in args.train]
        validation = [read_scan(path) for path in args.validation]
        digests = set()
        for scan in (*train, *validation):
            if scan.digest in digests:
                raise ValueError(f"scan digest {scan.digest} occurs more than once across split inputs")
            digests.add(scan.digest)
        shared_families = {scan.family for scan in train} & {scan.family for scan in validation}
        if shared_families:
            raise ValueError(f"incident families appear in both splits: {', '.join(sorted(shared_families))}")

        torch.set_num_threads(1)
        torch.use_deterministic_algorithms(True)
        artifact, report = fit_review_model(train, validation, args)
        if args.diagnostics is not None:
            write_json(args.diagnostics, report)
        else:
            print(json.dumps(report, allow_nan=False, indent=2))
        if len(artifact) == 1:
            raise ValueError("no head could be trained; see the diagnostics")
        write_json(args.output, artifact)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"{parser.prog}: error: {exc}\n")


if __name__ == "__main__":
    main()
