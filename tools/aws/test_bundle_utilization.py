import datetime as dt
import json
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path


SCRIPT = Path(__file__).with_name("bundle-utilization.py")
START = "2026-01-01T00:00:00Z"
END = "2026-01-02T00:00:00Z"
START_SECONDS = 1_767_225_600
DAY_SECONDS = 86_400
INSTANCE = "i-0123456789abcdef0"
VOLUME = "vol-0123456789abcdef0"


def ec2(period=300):
    return {
        "kind": "ec2_instance",
        "id": INSTANCE,
        "instance_type": "m7i.large",
        "monitoring_period_seconds": period,
        "representative": True,
        "configuration_stable": True,
        "continuously_running": True,
        "standalone": True,
        "accelerator_free": True,
        "metric_ids": {
            "cpu_max_percent": "cpu",
            "network_in_sum_bytes": "network_in",
            "network_out_sum_bytes": "network_out",
        },
    }


def ebs(resource_id=VOLUME):
    return {
        "kind": "ebs_volume",
        "id": resource_id,
        "volume_type": "gp3",
        "provisioned_iops": 8000,
        "attached_instance_id": INSTANCE,
        "representative": True,
        "configuration_stable": True,
        "continuously_attached": True,
        "metric_ids": {
            "iops_average_max": "volume_iops",
            "volume_iops_exceeded_max": "volume_iops_exceeded",
            "volume_throughput_exceeded_max": "volume_throughput_exceeded",
            "instance_iops_exceeded_max": "instance_iops_exceeded",
            "instance_throughput_exceeded_max": "instance_throughput_exceeded",
        },
    }


def scaling_group(period=300):
    return {
        "kind": "autoscaling_group",
        "id": "web fleet",
        "monitoring_period_seconds": period,
        "representative": True,
        "configuration_stable": True,
        "homogeneous_instance_capacity": True,
        "cpu_in_service_only": True,
        "min_size": 2,
        "max_size": 6,
        "metric_ids": {
            "group_min_size": "minimum",
            "group_max_size": "maximum",
            "group_desired_capacity": "desired",
            "group_in_service_instances": "serving",
            "cpu_average_percent": "cpu_average",
            "cpu_max_percent": "cpu_peak",
            "cpu_sample_count": "cpu_samples",
        },
    }


def inventory(*resources):
    return {
        "version": 1,
        "account_id": "123456789012",
        "region": "us-east-1",
        "observation": {"started_at": START, "ended_at": END},
        "resources": list(resources),
    }


def result(query_id, timestamps, value, status="Complete"):
    times = list(timestamps)
    return {
        "Id": query_id,
        "StatusCode": status,
        "Timestamps": times,
        "Values": [value] * len(times),
    }


def response(*results, **metadata):
    return {"MetricDataResults": list(results), **metadata}


def page(request_token, *results, **metadata):
    return {"request_next_token": request_token, "response": response(*results, **metadata)}


def timeline(period, days=1):
    return range(START_SECONDS, START_SECONDS + days * DAY_SECONDS, period)


def ec2_results(period=300, days=1):
    times = timeline(period, days)
    return [result("cpu", times, 1.25), result("network_in", times, 0), result("network_out", times, 20)]


class BundleUtilizationTests(unittest.TestCase):
    def run_bundle(self, data, *pages):
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for index, document in enumerate((data, *pages)):
                path = Path(tmp) / f"capture-{index}.json"
                text = document if isinstance(document, str) else json.dumps(document)
                path.write_text(text, encoding="utf-8")
                paths.append(str(path))
            return subprocess.run(
                [sys.executable, str(SCRIPT), *paths], capture_output=True, text=True, check=False,
            )

    def bundle(self, data, *pages):
        completed = self.run_bundle(data, *pages)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stderr, "")
        return json.loads(completed.stdout)

    def invalid(self, data, *pages, error):
        completed = self.run_bundle(data, *pages)
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertEqual(completed.stdout, "")
        self.assertIn(error, completed.stderr)

    def test_assembles_ec2_and_ebs_for_a_full_review_window(self):
        resources = inventory(ec2(), ebs())
        resources["observation"]["ended_at"] = "2026-01-15T00:00:00Z"
        volume_queries = resources["resources"][1]["metric_ids"].values()
        volume_results = [
            result(query_id, timeline(60, 14), 924.5 if query_id == "volume_iops" else 0)
            for query_id in volume_queries
        ]
        cpu, received, sent = ec2_results(days=14)
        cpu["Timestamps"].reverse()
        cpu["Values"][0] = 4.75
        received["Timestamps"][0] = "2025-12-31T19:00:00-05:00"
        sent["Timestamps"][0] = dt.datetime.fromtimestamp(
            START_SECONDS, tz=dt.timezone.utc,
        ).isoformat()
        completed = self.run_bundle(resources, response(*volume_results, received, sent, cpu))
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(sum(line.startswith("    {") for line in completed.stdout.splitlines()), 2)
        capture = json.loads(completed.stdout)
        instance, volume = capture["resources"]
        self.assertEqual(capture["version"], 1)
        self.assertEqual(capture["account_id"], "123456789012")
        self.assertEqual(capture["observation"], resources["observation"])
        self.assertNotIn("metric_ids", instance)
        self.assertNotIn("metric_ids", volume)
        self.assertTrue(instance["metrics_complete"])
        self.assertTrue(volume["metrics_complete"])
        self.assertEqual(instance["metrics"]["cpu_max_percent"][-2:], [1.25, 4.75])
        self.assertEqual(instance["metrics"]["network_in_sum_bytes"][0], 0)
        self.assertEqual(volume["metrics"]["iops_average_max"], [924.5] * (14 * 1440))

    def test_completes_linked_pages_and_automatic_cli_aggregation(self):
        timestamps = timeline(300)
        cpu_first = result("cpu", timestamps[100:], 2.5, "PartialData")
        cpu_last = result("cpu", timestamps[:100], 1.25)
        _, received, sent = ec2_results()
        linked = (
            page(None, cpu_first, received, NextToken="second"),
            page("second", sent, cpu_last),
        )
        aggregate = response(cpu_first, received, sent, cpu_last)
        for saved in (linked, (aggregate,)):
            with self.subTest(saved=len(saved)):
                row = self.bundle(inventory(ec2()), *saved)["resources"][0]
                self.assertTrue(row["metrics_complete"])
                self.assertEqual(row["metrics"]["cpu_max_percent"], [1.25] * 100 + [2.5] * 188)

    def test_scaling_metrics_preserve_native_group_and_cpu_periods(self):
        group = scaling_group()
        minute = timeline(60)
        ec2_cpu = timeline(300)
        records = [
            result("minimum", minute, 2.0), result("maximum", minute, 6),
            result("desired", minute, 2), result("serving", minute, 2),
            result("cpu_average", ec2_cpu, 1.5), result("cpu_peak", ec2_cpu, 4.25),
            result("cpu_samples", ec2_cpu, 2),
        ]
        row = self.bundle(inventory(group), response(*records))["resources"][0]
        self.assertEqual(row["id"], "web fleet")
        self.assertTrue(row["cpu_in_service_only"])
        self.assertTrue(row["metrics_complete"])
        self.assertEqual(row["metrics"]["group_min_size"], [2] * 1440)
        self.assertEqual(row["metrics"]["cpu_sample_count"], [2] * 288)
        row = self.bundle(inventory(group), response(*records[:-1]))["resources"][0]
        self.assertFalse(row["metrics_complete"])
        self.assertIsNone(row["metrics"]["cpu_sample_count"])

    def test_scaling_inventory_and_count_values_fail_closed(self):
        for minimum, maximum in ((7, 6), (True, 6), (1, 2**32)):
            group = {**scaling_group(), "min_size": minimum, "max_size": maximum}
            self.invalid(inventory(group), response(), error="Auto Scaling")
        group = scaling_group()
        for value in (2.5, 2**32):
            self.invalid(inventory(group), response(result("cpu_samples", [START_SECONDS], value)),
                         error="unsigned 32-bit integers")
        self.invalid(inventory(group), response(result("cpu_samples", [START_SECONDS + 60], 2)),
                     error="not aligned")
        known_group = {**group, "id": INSTANCE}
        self.assertEqual(len(self.bundle(inventory(ec2(), known_group), response())["resources"]), 2)

    def test_preserves_zero_and_missing_native_buckets(self):
        cpu, _, sent = ec2_results(60)
        received = result("network_in", [START_SECONDS + 60], 0)
        row = self.bundle(inventory(ec2(60)), response(cpu, received, sent))["resources"][0]
        self.assertFalse(row["metrics_complete"])
        self.assertEqual(len(row["metrics"]["network_in_sum_bytes"]), 1440)
        self.assertEqual(row["metrics"]["network_in_sum_bytes"][:3], [None, 0, None])
        self.assertIsNone(row["metrics"]["network_in_sum_bytes"][-1])

        missing = self.bundle(inventory(ec2(60)), response(cpu, sent))["resources"][0]
        self.assertFalse(missing["metrics_complete"])
        self.assertIsNone(missing["metrics"]["network_in_sum_bytes"])

    def test_partial_or_failed_stream_never_certifies_full_coverage(self):
        for status in ("PartialData", "Forbidden", "InternalError", None):
            with self.subTest(status=status):
                cpu, received, sent = ec2_results()
                cpu["StatusCode"] = status
                row = self.bundle(inventory(ec2()), response(cpu, received, sent))["resources"][0]
                self.assertFalse(row["metrics_complete"])

        cpu, received, sent = ec2_results()
        errored = result("cpu", [], 0, "InternalError")
        row = self.bundle(inventory(ec2()), response(errored, cpu, received, sent))["resources"][0]
        self.assertFalse(row["metrics_complete"])

    def test_messages_or_unconsumed_token_suppress_completeness(self):
        warning = [{"Code": "InsufficientData", "Value": "CloudWatch warning"}]
        cpu, received, sent = ec2_results()
        per_metric_warning = deepcopy(cpu)
        per_metric_warning["Messages"] = warning
        pages = [
            response(cpu, received, sent, NextToken="unconsumed"),
            response(cpu, received, sent, Messages=warning),
            response(per_metric_warning, received, sent),
            page(None, cpu, received, sent, NextToken="unconsumed"),
        ]
        for saved in pages:
            with self.subTest(saved=tuple(saved)):
                row = self.bundle(inventory(ec2()), saved)["resources"][0]
                self.assertFalse(row["metrics_complete"])

    def test_rejects_unlinked_duplicate_and_mixed_raw_pages(self):
        cpu, received, sent = ec2_results()
        initial = page(None, cpu, NextToken="second")
        for second, error in (
            (page("wrong", received, sent), "ordered continuation chain"),
            (page("second", received, sent, NextToken="second"), "repeated a pagination token"),
            (response(received, sent), "require request_next_token"),
            (page("second", received, sent, sent), "duplicate query ID"),
        ):
            with self.subTest(error=error):
                self.invalid(inventory(ec2()), initial, second, error=error)
        self.invalid(inventory(ec2()), page("second", cpu, received, sent), error="continuation chain")
        self.invalid(inventory(ec2()), page(None), page(None), error="continuation chain")

    def test_rejects_duplicate_conflicting_out_of_window_and_misaligned_values(self):
        exact = result("cpu", [START_SECONDS], 1)
        same = result("cpu", ["2026-01-01T00:00:00+00:00"], 1)
        conflicting = result("cpu", [START_SECONDS], 3)
        for extra in (same, conflicting):
            self.invalid(inventory(ec2()), response(exact, extra), error="duplicate timestamp")
        for time in (START_SECONDS - 300, START_SECONDS + DAY_SECONDS):
            self.invalid(inventory(ec2()), response(result("cpu", [time], 1)), error="outside the observation")
        for time in (START_SECONDS + 60, START_SECONDS + 1):
            self.invalid(inventory(ec2()), response(result("cpu", [time], 1)), error="native period")
        self.invalid(inventory(ec2()), response(result("cpu", ["2026-01-01T00:00:00"], 1)), error="time zone")
        self.invalid(
            inventory(ec2()), response(result("cpu", ["2026-01-01T00:00:00+00:60"], 1)),
            error="time zone",
        )
        fractional = json.dumps(response(exact)).replace(str(START_SECONDS), f"{START_SECONDS}.0000000001")
        self.invalid(inventory(ec2()), fractional, error="timestamps must be whole seconds")

    def test_rejects_invalid_point_shape_value_status_and_unmapped_query(self):
        for change, reason in (
            ({"Id": "unknown"}, "matching inventory query ID"),
            ({"Values": []}, "pair its timestamps and values"),
            ({"Values": [101]}, "range 0 to 100 percent"),
            ({"Values": [True]}, "finite nonnegative numbers"),
            ({"Values": [-5]}, "finite nonnegative numbers"),
            ({"Values": [float("nan")]}, "non-finite number"),
            ({"StatusCode": "InProgress"}, "Unrecognized CloudWatch metric StatusCode"),
        ):
            with self.subTest(reason=reason):
                sample = result("cpu", [START_SECONDS], 1)
                sample.update(change)
                self.invalid(inventory(ec2()), response(sample), error=reason)
        self.invalid(
            inventory(ec2()), response(result("network_in", [START_SECONDS], 2.5)), error="whole bytes",
        )
        self.invalid(
            inventory(ebs()), response(result("instance_iops_exceeded", [START_SECONDS], 0.25)),
            error="zero or one",
        )

    def test_inventory_rejects_bad_window_unknown_fields_and_conflicts(self):
        bad_window = inventory(ec2())
        bad_window["observation"]["started_at"] = "2026-01-01T00:01:00Z"
        self.invalid(bad_window, response(), error="UTC midnights")
        duplicate_key = json.dumps(inventory(ec2())).replace('"version": 1', '"version": 1, "version": 1')
        self.invalid(duplicate_key, response(), error="duplicate key")
        credentials = inventory(ec2())
        credentials["aws_secret_access_key"] = "must not be forwarded"
        self.invalid(credentials, response(), error="recognized fields")
        self.invalid(inventory(ec2(), ec2()), response(), error="duplicate AWS resource ID")
        second = ec2()
        second["id"] = "i-1123456789abcdef0"
        self.invalid(inventory(ec2(), second), response(), error="conflicting metric series")
        unknown_period = ec2()
        unknown_period["monitoring_period_seconds"] = None
        self.invalid(inventory(unknown_period), response(), error="known monitoring period")

    def test_same_instance_limit_series_can_supply_two_attached_volumes(self):
        first, second = ebs(), ebs("vol-1123456789abcdef0")
        for volume in (first, second):
            volume["metric_ids"] = {
                "instance_iops_exceeded_max": "shared_iops",
                "instance_throughput_exceeded_max": "shared_throughput",
            }
        saved = response(result("shared_iops", [START_SECONDS], 0))
        rows = self.bundle(inventory(first, second), saved)["resources"]
        self.assertFalse(rows[0]["metrics_complete"])
        self.assertEqual(rows[0]["metrics"], rows[1]["metrics"])
        self.assertEqual(rows[1]["metrics"]["instance_iops_exceeded_max"][:2], [0, None])
        second["attached_instance_id"] = "i-1123456789abcdef0"
        self.invalid(inventory(first, second), saved, error="conflicting metric series")


if __name__ == "__main__":
    unittest.main()
