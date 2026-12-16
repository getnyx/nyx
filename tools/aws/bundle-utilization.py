#!/usr/bin/env python3
"""Build a Nyx AWS utilization snapshot from local inventory and CloudWatch JSON."""

import argparse
import datetime as dt
import json
import re
import sys
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Optional


DAY_SECONDS = 86_400
# GetMetricData keeps 300-second data for up to 63 days and 60-second data
# for up to 15 days. One request cannot supply native data for a longer window.
MAX_WINDOW_DAYS = 63
EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
TIMESTAMP = (
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.0+)?"
    r"(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
QUERY_ID = r"[a-z][a-zA-Z0-9_]{0,254}"
INSTANCE_ID = r"i-(?:[0-9a-f]{8}|[0-9a-f]{17})"
VOLUME_ID = r"vol-(?:[0-9a-f]{8}|[0-9a-f]{17})"
ENVELOPE_FIELDS = {"version", "account_id", "region", "observation", "resources"}
COMMON_FLAGS = {"representative", "configuration_stable"}
INSTANCE_FLAGS = {"continuously_running", "standalone", "accelerator_free"}
VOLUME_FLAGS = {"continuously_attached"}
SCALING_FLAGS = {"homogeneous_instance_capacity", "cpu_in_service_only"}
INSTANCE_FIELDS = {"instance_type", "monitoring_period_seconds"}
VOLUME_FIELDS = {"volume_type", "provisioned_iops", "attached_instance_id"}
SCALING_FIELDS = {"monitoring_period_seconds", "min_size", "max_size"}
INSTANCE_METRICS = {
    "cpu_max_percent": "percent",
    "network_in_sum_bytes": "bytes",
    "network_out_sum_bytes": "bytes",
}
VOLUME_METRICS = {
    "iops_average_max": "iops",
    "volume_iops_exceeded_max": "binary",
    "volume_throughput_exceeded_max": "binary",
    "instance_iops_exceeded_max": "binary",
    "instance_throughput_exceeded_max": "binary",
}
SCALING_METRICS = {
    "group_min_size": "count",
    "group_max_size": "count",
    "group_desired_capacity": "count",
    "group_in_service_instances": "count",
    "cpu_average_percent": "percent",
    "cpu_max_percent": "percent",
    "cpu_sample_count": "count",
}
RESOURCE_METRICS = {
    "ec2_instance": INSTANCE_METRICS,
    "ebs_volume": VOLUME_METRICS,
    "autoscaling_group": SCALING_METRICS,
}
STATUSES = {"Complete", "PartialData", "Forbidden", "InternalError"}


def matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def require_fields(data, allowed, description):
    if not isinstance(data, dict) or data.keys() - allowed:
        raise ValueError(f"Expected {description} with only recognized fields.")


def iso_timestamp(value):
    if not matches(value, TIMESTAMP):
        raise ValueError("Expected a whole-second RFC 3339 timestamp with a time zone.")
    # Python versions before 3.11 support the equivalent explicit UTC offset.
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        return dt.datetime.fromisoformat(text).astimezone(dt.timezone.utc)
    except (OverflowError, ValueError) as error:
        raise ValueError("Invalid RFC 3339 timestamp.") from error


def epoch_seconds(time):
    delta = time - EPOCH
    return delta.days * DAY_SECONDS + delta.seconds


def sample_timestamp(value):
    if type(value) is int:
        return value
    if isinstance(value, Decimal):
        if value != value.to_integral_value():
            raise ValueError("CloudWatch timestamps must be whole seconds.")
        return value
    return epoch_seconds(iso_timestamp(value))


@dataclass(frozen=True)
class Window:
    start: int
    end: int

    @classmethod
    def read(cls, observation):
        require_fields(observation, {"started_at", "ended_at"}, "an observation")
        window = cls(
            epoch_seconds(iso_timestamp(observation.get("started_at"))),
            epoch_seconds(iso_timestamp(observation.get("ended_at"))),
        )
        if window.start % DAY_SECONDS or window.end % DAY_SECONDS or window.end <= window.start:
            raise ValueError("Observation boundaries must be ordered UTC midnights.")
        if window.end - window.start > MAX_WINDOW_DAYS * DAY_SECONDS:
            raise ValueError("A CloudWatch capture can cover at most 63 days at native resolution.")
        return window

    def buckets(self, period):
        return (self.end - self.start) // period

    def bucket(self, timestamp, period):
        if not self.start <= timestamp < self.end:
            raise ValueError("A CloudWatch result has a timestamp outside the observation.")
        bucket, remainder = divmod(timestamp - self.start, period)
        if remainder:
            raise ValueError("A CloudWatch result is not aligned to its metric's native period.")
        return int(bucket)


@dataclass(frozen=True)
class Metric:
    name: str
    resource: tuple
    period: int
    unit: str


def read_instance(row):
    instance_type = row.get("instance_type")
    period = row.get("monitoring_period_seconds")
    if not matches(row.get("id"), INSTANCE_ID):
        raise ValueError("Expected a valid EC2 instance ID.")
    if instance_type is not None and not matches(instance_type, r"[a-z0-9-]+\.[a-z0-9-]+"):
        raise ValueError("Expected a valid EC2 instance type.")
    if period is not None and (type(period) is not int or period not in (60, 300)):
        raise ValueError("EC2 monitoring_period_seconds must be 60 or 300 when known.")
    return period


def read_volume(row):
    attached_instance_id = row.get("attached_instance_id")
    volume_type = row.get("volume_type")
    iops = row.get("provisioned_iops")
    if not matches(row.get("id"), VOLUME_ID):
        raise ValueError("Expected a valid EBS volume ID.")
    if attached_instance_id is not None and not matches(attached_instance_id, INSTANCE_ID):
        raise ValueError("Expected a valid EC2 instance ID for the EBS attachment.")
    if volume_type is not None and not matches(volume_type, r"[a-z0-9]+"):
        raise ValueError("Expected a valid EBS volume type.")
    if iops is not None and (type(iops) is not int or not 0 <= iops <= (1 << 32) - 1):
        raise ValueError("EBS provisioned_iops must be an unsigned 32-bit integer when known.")
    if volume_type == "gp3" and iops is not None and iops < 3000:
        raise ValueError("Standard gp3 volumes have at least 3,000 provisioned IOPS.")
    return 60


def read_scaling_group(row):
    if not matches(row.get("id"), r"[\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]{1,255}"):
        raise ValueError("Expected a valid EC2 Auto Scaling group name.")
    period = row.get("monitoring_period_seconds")
    if period is not None and (type(period) is not int or period not in (60, 300)):
        raise ValueError("Auto Scaling EC2 monitoring_period_seconds must be 60 or 300 when known.")
    minimum, maximum = row.get("min_size"), row.get("max_size")
    for capacity in (minimum, maximum):
        if capacity is not None and (type(capacity) is not int or not 0 <= capacity < (1 << 32)):
            raise ValueError("Auto Scaling min_size and max_size must be unsigned 32-bit integers when known.")
    if minimum is not None and maximum is not None and minimum > maximum:
        raise ValueError("Auto Scaling min_size cannot exceed max_size.")
    return period


def read_inventory(inventory):
    require_fields(inventory, ENVELOPE_FIELDS, "an inventory")
    if type(inventory.get("version")) is not int or inventory["version"] != 1:
        raise ValueError("Expected an AWS utilization inventory with version 1.")
    if not matches(inventory.get("account_id"), r"[0-9]{12}") or not matches(
        inventory.get("region"), r"[a-z0-9]+(?:-[a-z0-9]+)+-[0-9]+"
    ):
        raise ValueError("Expected a 12-digit AWS account ID and AWS region.")
    window = Window.read(inventory.get("observation"))
    rows = inventory.get("resources")
    if not isinstance(rows, list):
        raise ValueError("Expected a list of AWS resources in the inventory.")

    seen_resources = set()
    metrics = {}
    for row in rows:
        kind = row.get("kind") if isinstance(row, dict) else None
        if kind == "ec2_instance":
            flags, fields = INSTANCE_FLAGS, INSTANCE_FIELDS
            period = read_instance(row)
        elif kind == "ebs_volume":
            flags, fields = VOLUME_FLAGS, VOLUME_FIELDS
            period = read_volume(row)
        elif kind == "autoscaling_group":
            flags, fields = SCALING_FLAGS, SCALING_FIELDS
            period = read_scaling_group(row)
        else:
            raise ValueError("Expected an ec2_instance, ebs_volume, or autoscaling_group inventory record.")
        definitions = RESOURCE_METRICS[kind]
        flags = flags | COMMON_FLAGS
        require_fields(row, {"kind", "id", "metric_ids"} | flags | fields, "a resource")
        if any(row.get(name) is not None and type(row[name]) is not bool for name in flags):
            raise ValueError("Inventory workload and configuration observations must be boolean or null.")
        resource_id = row["id"]
        identity = (kind, resource_id)
        if identity in seen_resources:
            raise ValueError("The inventory contains a duplicate AWS resource ID.")
        seen_resources.add(identity)
        mapping = row.get("metric_ids", {})
        require_fields(mapping, definitions.keys(), "a metric_ids mapping")
        for name, query_id in mapping.items():
            if not matches(query_id, QUERY_ID):
                raise ValueError("Expected a valid CloudWatch MetricDataQuery ID.")
            sample_period = 60 if kind == "autoscaling_group" and name.startswith("group_") else period
            if sample_period is None:
                raise ValueError("Mapped EC2 metrics require a known monitoring period.")
            source = (kind, resource_id)
            if kind == "ebs_volume" and name.startswith("instance_"):
                attached_instance = row.get("attached_instance_id")
                if attached_instance is None:
                    raise ValueError("Mapped instance limit metrics require a known EBS attachment.")
                source = ("ec2_instance", attached_instance)
            metric = Metric(name, source, sample_period, definitions[name])
            if metrics.setdefault(query_id, metric) != metric:
                raise ValueError("A CloudWatch query ID is assigned to conflicting metric series.")
    return window, metrics


def token(value):
    if value is not None and (not isinstance(value, str) or not value or value.strip() != value):
        raise ValueError("A CloudWatch pagination token must be a nonempty string or null.")
    return value


def has_messages(data):
    messages = data.get("Messages", [])
    if not isinstance(messages, list) or not all(isinstance(message, dict) for message in messages):
        raise ValueError("Expected CloudWatch Messages to be a list of objects.")
    return bool(messages)


def sample_value(value, unit):
    if type(value) not in (Decimal, int) or not 0 <= value <= sys.float_info.max:
        raise ValueError("CloudWatch metric values must be finite nonnegative numbers.")
    if unit == "percent" and value > 100:
        raise ValueError("CloudWatch CPU utilization must be in the range 0 to 100 percent.")
    if unit == "bytes" and isinstance(value, Decimal) and value != value.to_integral_value():
        raise ValueError("CloudWatch network totals must be whole bytes.")
    if unit == "count":
        if value >= (1 << 32) or isinstance(value, Decimal) and value != value.to_integral_value():
            raise ValueError("CloudWatch instance and sample counts must be unsigned 32-bit integers.")
        return int(value)
    if unit == "binary" and value not in (0, 1):
        raise ValueError("CloudWatch exceeded checks must be zero or one.")
    encoded = float(value) if isinstance(value, Decimal) else value
    if encoded == 0 and value != 0:
        raise ValueError("A CloudWatch metric value underflowed its numeric representation.")
    return encoded


@dataclass
class Series:
    metric: Metric
    points: dict = field(default_factory=dict)
    last_status: Optional[str] = None
    had_error: bool = False

    def append(self, result, window):
        status = result.get("StatusCode")
        if status is not None and (not isinstance(status, str) or status not in STATUSES):
            raise ValueError("Unrecognized CloudWatch metric StatusCode.")
        self.last_status = status
        messages = has_messages(result)
        self.had_error = self.had_error or messages or status in (None, "Forbidden", "InternalError")
        timestamps = result.get("Timestamps")
        values = result.get("Values")
        if "Timestamps" not in result and "Values" not in result:
            return
        if not isinstance(timestamps, list) or not isinstance(values, list) or len(timestamps) != len(values):
            raise ValueError("Each CloudWatch result must pair its timestamps and values.")
        for time, value in zip(timestamps, values):
            bucket = window.bucket(sample_timestamp(time), self.metric.period)
            if bucket in self.points:
                raise ValueError("A CloudWatch series contains a duplicate timestamp.")
            self.points[bucket] = sample_value(value, self.metric.unit)

    def complete(self, window):
        return (
            not self.had_error
            and self.last_status == "Complete"
            and len(self.points) == window.buckets(self.metric.period)
        )

    def dense(self, window):
        if not self.points:
            return None
        values = [None] * window.buckets(self.metric.period)
        for bucket, value in self.points.items():
            values[bucket] = value
        return values


def read_pages(pages, series, window):
    expected_next = None
    seen_tokens = set()
    complete = True
    for index, page in enumerate(pages):
        if not isinstance(page, dict):
            raise ValueError("Expected a CloudWatch response object.")
        wrapped = "response" in page or "request_next_token" in page
        if wrapped:
            if page.keys() != {"request_next_token", "response"}:
                raise ValueError("Expected a page wrapper with request_next_token and response.")
            if token(page["request_next_token"]) != expected_next or (index and expected_next is None):
                raise ValueError("CloudWatch pages do not form an ordered continuation chain.")
            page = page["response"]
        elif len(pages) != 1:
            raise ValueError("Multiple raw responses require request_next_token page wrappers.")
        if not isinstance(page, dict) or not isinstance(page.get("MetricDataResults"), list):
            raise ValueError("Expected CloudWatch MetricDataResults in the response.")
        expected_next = token(page.get("NextToken"))
        if expected_next is not None:
            if expected_next in seen_tokens:
                raise ValueError("CloudWatch repeated a pagination token.")
            seen_tokens.add(expected_next)
        messages = has_messages(page)
        complete = complete and not messages

        seen_ids = set()
        for result in page["MetricDataResults"]:
            query_id = result.get("Id") if isinstance(result, dict) else None
            if not isinstance(query_id, str) or query_id not in series:
                raise ValueError("A CloudWatch result has no matching inventory query ID.")
            if wrapped and query_id in seen_ids:
                raise ValueError("A raw CloudWatch page contains a duplicate query ID.")
            seen_ids.add(query_id)
            series[query_id].append(result, window)
    return complete and expected_next is None


def bundle(inventory, pages):
    window, metrics = read_inventory(inventory)
    series = {query_id: Series(metric) for query_id, metric in metrics.items()}
    complete = read_pages(pages, series, window)
    values = {query_id: metric.dense(window) for query_id, metric in series.items()}
    resources = []
    for row in inventory["resources"]:
        mapping = row.get("metric_ids", {})
        definitions = RESOURCE_METRICS[row["kind"]]
        resources.append({
            **{name: value for name, value in row.items() if name != "metric_ids"},
            "metrics_complete": (
                complete
                and mapping.keys() == definitions.keys()
                and all(series[query_id].complete(window) for query_id in mapping.values())
            ),
            "metrics": {name: values[query_id] for name, query_id in mapping.items()},
        })
    return {**inventory, "resources": resources}


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("A JSON object contains a duplicate key.")
        result[key] = value
    return result


def invalid_json_constant(_value):
    raise ValueError("JSON input contains a non-finite number.")


def load(path):
    with path.open(encoding="utf-8") as source:
        return json.load(
            source, object_pairs_hook=unique_keys, parse_float=Decimal, parse_constant=invalid_json_constant,
        )


def write_snapshot(snapshot):
    sys.stdout.write("{\n")
    for name in ("version", "account_id", "region", "observation"):
        encoded = json.dumps(snapshot[name], separators=(",", ":"), allow_nan=False)
        sys.stdout.write(f'  "{name}": {encoded},\n')
    # Keep each resource's source location readable without expanding its series.
    sys.stdout.write('  "resources": [\n')
    for index, resource in enumerate(snapshot["resources"]):
        sys.stdout.write(",\n    " if index else "    ")
        json.dump(resource, sys.stdout, separators=(",", ":"), allow_nan=False)
    sys.stdout.write("\n  ]\n}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path, help="AWS resource inventory with metric_ids mappings")
    parser.add_argument(
        "responses", type=Path, nargs="+", help="Full AWS CLI JSON response or ordered wrapped API pages",
    )
    args = parser.parse_args()
    try:
        snapshot = bundle(load(args.inventory), [load(path) for path in args.responses])
    except (OSError, ValueError, InvalidOperation) as error:
        parser.exit(2, f"Could not build AWS utilization snapshot. {error}\n")
    write_snapshot(snapshot)


if __name__ == "__main__":
    main()
