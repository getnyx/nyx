import datetime as dt
import gzip
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("bundle-transfer.py")
ACCOUNT = "123456789012"
REGION = "us-east-1"
VPC = "vpc-11111111"
ROUTE_TABLE = "rtb-11111111"
GATEWAY = "nat-11111111"
INTERFACE = "eni-11111111"
NAT = "10.0.0.220"
CLIENT = "10.0.1.5"
S3 = "52.216.92.3"
DYNAMODB = "52.119.232.4"
START = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
START_SECONDS = int(START.timestamp())
DAY_SECONDS = 86_400
DAYS = 14
FIELDS = (
    "version account_id region vpc_id interface_id start end type flow_direction action "
    "log_status srcaddr dstaddr pkt_srcaddr pkt_dstaddr pkt_src_aws_service "
    "pkt_dst_aws_service protocol srcport dstport bytes"
).split()
HEADER = " ".join(field.replace("_", "-") for field in FIELDS)


def transfer(service="s3"):
    suffix, prefix = (
        ("11111111", "52.216.0.0/16")
        if service == "s3"
        else ("22222222", "52.119.232.0/24")
    )
    return {
        "service": service,
        "service_region": REGION,
        "vpc_id": VPC,
        "route_table_id": ROUTE_TABLE,
        "nat_gateway_id": GATEWAY,
        "nat_interface_id": INTERFACE,
        "endpoint": {
            "id": f"vpce-{suffix}",
            "vpc_id": VPC,
            "region": REGION,
            "service": service,
            "type": "gateway",
            "state": "available",
            "prefix_list_id": f"pl-{suffix}",
            "associated": False,
        },
        "traffic": {
            "source": "aws_vpc_flow_logs",
            "counting_point": "zonal_nat_workload_side",
            "evidence_ref": "flow-logs-window-1",
            "service_attribution_evidence_ref": f"{service}-resource-provenance-1",
            "complete": True,
        },
        "eligibility": {
            "route_evidence_ref": "routes-review-1",
            "network_access_evidence_ref": "net-access-review-1",
            "service_access_evidence_ref": f"{service}-policy-review-1",
            "route_coverage_verified": True,
            "network_access_verified": True,
            "service_access_verified": True,
        },
        "flow_filter": {
            "nat_private_ipv4": [NAT],
            "workload_ipv4_cidrs": ["10.0.1.0/24"],
            "service_ipv4_cidrs": [prefix],
        },
    }


def inventory(*paths, days=DAYS):
    return {
        "kind": "cloud.aws.transfer",
        "version": 1,
        "account_id": ACCOUNT,
        "region": REGION,
        "observation": {
            "started_at": START.isoformat().replace("+00:00", "Z"),
            "ended_at": (START + dt.timedelta(days=days)).isoformat().replace("+00:00", "Z"),
            "representative": True,
            "configuration_stable": True,
            "complete": True,
        },
        "paths": list(paths),
    }


def request(**changes):
    fields = {
        "version": 5,
        "account_id": ACCOUNT,
        "region": REGION,
        "vpc_id": VPC,
        "interface_id": INTERFACE,
        "start": START_SECONDS + 10,
        "end": START_SECONDS + 20,
        "type": "IPv4",
        "flow_direction": "ingress",
        "action": "ACCEPT",
        "log_status": "OK",
        "srcaddr": CLIENT,
        "dstaddr": NAT,
        "pkt_srcaddr": CLIENT,
        "pkt_dstaddr": S3,
        "pkt_src_aws_service": "-",
        "pkt_dst_aws_service": "S3",
        "protocol": 6,
        "srcport": 50_600,
        "dstport": 443,
        "bytes": 100,
    }
    fields.update(changes)
    assert fields.keys() == set(FIELDS)
    return " ".join(str(fields[name]) for name in FIELDS)


def nat_legs(remote=S3, tag="S3", outbound=100, inbound=900):
    return [
        request(pkt_dstaddr=remote, pkt_dst_aws_service=tag, bytes=outbound),
        request(
            flow_direction="egress",
            srcaddr=NAT,
            dstaddr=remote,
            pkt_srcaddr=NAT,
            pkt_dstaddr=remote,
            pkt_dst_aws_service=tag,
            srcport=62_003,
            bytes=outbound,
        ),
        request(
            srcaddr=remote,
            pkt_srcaddr=remote,
            pkt_dstaddr=NAT,
            pkt_src_aws_service=tag,
            pkt_dst_aws_service="-",
            srcport=443,
            dstport=62_003,
            bytes=inbound,
        ),
        request(
            flow_direction="egress",
            srcaddr=NAT,
            dstaddr=CLIENT,
            pkt_srcaddr=remote,
            pkt_dstaddr=CLIENT,
            pkt_src_aws_service=tag,
            pkt_dst_aws_service="-",
            srcport=443,
            dstport=50_600,
            bytes=inbound,
        ),
    ]


def delivery(day, status="NODATA", interface=INTERFACE):
    start = START_SECONDS + day * DAY_SECONDS
    return request(
        interface_id=interface,
        start=start,
        end=start + 60,
        type="-",
        flow_direction="-",
        action="-",
        log_status=status,
        srcaddr="-",
        dstaddr="-",
        pkt_srcaddr="-",
        pkt_dstaddr="-",
        pkt_dst_aws_service="-",
        protocol="-",
        srcport="-",
        dstport="-",
        bytes="-",
    )


def totals(request_bytes=0, response_bytes=0, skipped_records=0, unattributed_records=0):
    return {
        "request_bytes": request_bytes,
        "response_bytes": response_bytes,
        "skipped_records": skipped_records,
        "unattributed_records": unattributed_records,
    }


class BundleTransferTests(unittest.TestCase):
    def run_bundle(self, data, *chunks, gzip_last=False):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "inventory.json"
            source.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
            paths = []
            for index, rows in enumerate(chunks):
                compressed = gzip_last and index == len(chunks) - 1
                path = Path(tmp) / f"flow-{index}.log"
                if compressed:
                    path = path.with_suffix(".log.gz")
                open_log = gzip.open if compressed else open
                with open_log(path, "wt", encoding="utf-8") as target:
                    target.writelines(f"{row}\n" for row in rows)
                paths.append(path)
            return subprocess.run(
                [sys.executable, str(SCRIPT), str(source), *paths],
                capture_output=True,
                text=True,
                check=False,
            )

    def bundle(self, data, *chunks, gzip_last=False):
        completed = self.run_bundle(data, *chunks, gzip_last=gzip_last)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stderr, "")
        return json.loads(completed.stdout)

    def invalid(self, data, *chunks, error):
        completed = self.run_bundle(data, *chunks)
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertEqual(completed.stdout, "")
        self.assertIn(error, completed.stderr)

    def test_counts_only_the_two_workload_legs_and_preserves_review_evidence(self):
        data = inventory(transfer(), transfer("dynamodb"))
        rows = [HEADER, *nat_legs(), *nat_legs(DYNAMODB, "DYNAMODB", 23, 53)]
        quiet = [delivery(day) for day in range(1, DAYS)]
        result = self.bundle(data, rows, [HEADER, *quiet], gzip_last=True)
        self.assertEqual(result["kind"], "cloud.aws.transfer")
        self.assertEqual(result["version"], 1)
        self.assertEqual(result["account_id"], ACCOUNT)
        self.assertEqual(result["region"], REGION)
        self.assertEqual(result["observation"], data["observation"])
        self.assertEqual(len(result["paths"]), 2)
        for bundled, original, measured in zip(
            result["paths"], data["paths"], [totals(100, 900), totals(23, 53)],
        ):
            expected = {key: value for key, value in original.items() if key != "flow_filter"}
            expected["traffic"] = {**original["traffic"], "days": [measured] + [totals()] * (DAYS - 1)}
            self.assertEqual(bundled, expected)

    def test_counts_only_scoped_regional_https_flows(self):
        outside_region = request(pkt_dstaddr="52.95.128.179", bytes=500)
        outside_workload = request(srcaddr="10.0.2.5", pkt_srcaddr="10.0.2.5", bytes=500)
        wrong_port = request(dstport=80, bytes=500)
        wrong_protocol = request(protocol=17, bytes=500)
        omitted_service = request(pkt_dst_aws_service="-", bytes=500)
        rejected = request(action="REJECT", bytes=500)
        data = inventory(transfer(), days=1)
        result = self.bundle(
            data,
            [
                *nat_legs(),
                outside_region,
                outside_workload,
                wrong_port,
                wrong_protocol,
                omitted_service,
                rejected,
            ],
        )
        traffic = result["paths"][0]["traffic"]
        self.assertEqual(traffic["days"], [totals(100, 900, unattributed_records=3)])
        self.assertFalse(traffic["complete"])

    def test_mismatched_address_fields_taint_potential_workload_facing_flows(self):
        ambiguous_request = request(pkt_srcaddr="10.0.1.6")
        ambiguous_response = request(
            flow_direction="egress",
            srcaddr=NAT,
            dstaddr=CLIENT,
            pkt_srcaddr=S3,
            pkt_dstaddr="10.0.1.6",
            pkt_src_aws_service="S3",
            pkt_dst_aws_service="-",
            srcport=443,
            dstport=50_600,
            bytes=900,
        )
        result = self.bundle(
            inventory(transfer(), days=1),
            [*nat_legs(), ambiguous_request, ambiguous_response],
        )
        traffic = result["paths"][0]["traffic"]
        self.assertFalse(traffic["complete"])
        self.assertEqual(traffic["days"], [totals(100, 900, unattributed_records=2)])

    def test_requires_day_delivery_and_marks_skips_on_every_path_sharing_the_interface(self):
        other_interface = "eni-22222222"
        other_path = transfer()
        other_path.update(
            route_table_id="rtb-22222222",
            nat_gateway_id="nat-22222222",
            nat_interface_id=other_interface,
        )
        data = inventory(transfer(), transfer("dynamodb"), other_path, days=2)
        skipped = delivery(1, "SKIPDATA")
        rows = [*nat_legs(), delivery(0, interface=other_interface), delivery(1, interface=other_interface)]
        result = self.bundle(data, rows)
        for path in result["paths"][:2]:
            self.assertFalse(path["traffic"]["complete"])
            self.assertEqual(path["traffic"]["days"][1], totals())
        self.assertTrue(result["paths"][2]["traffic"]["complete"])

        with_quiet_day = self.bundle(data, [*rows, delivery(1)])
        for path in with_quiet_day["paths"]:
            self.assertTrue(path["traffic"]["complete"])
            self.assertEqual(path["traffic"]["days"][1], totals())

        with_skipped_day = self.bundle(data, [*rows, skipped])
        for path in with_skipped_day["paths"][:2]:
            self.assertFalse(path["traffic"]["complete"])
            self.assertEqual(path["traffic"]["days"][1], totals(skipped_records=1))
        self.assertTrue(with_skipped_day["paths"][2]["traffic"]["complete"])

    def test_unknown_account_leaves_the_affected_interface_incomplete(self):
        other_path = transfer()
        other_interface = "eni-22222222"
        other_path.update(
            route_table_id="rtb-22222222",
            nat_gateway_id="nat-22222222",
            nat_interface_id=other_interface,
        )
        rows = [
            *nat_legs(),
            request(account_id="unknown", bytes=500),
            delivery(0, interface=other_interface),
        ]
        result = self.bundle(inventory(transfer(), other_path, days=1), rows)
        affected, other = (path["traffic"] for path in result["paths"])
        self.assertFalse(affected["complete"])
        self.assertEqual(affected["days"], [totals(100, 900, unattributed_records=1)])
        self.assertTrue(other["complete"])
        self.assertEqual(other["days"], [totals()])

    def test_preserves_an_incomplete_capture_attestation(self):
        path = transfer()
        path["traffic"]["complete"] = False
        result = self.bundle(inventory(path, days=1), [*nat_legs()])
        self.assertFalse(result["paths"][0]["traffic"]["complete"])
        self.assertEqual(result["paths"][0]["traffic"]["days"], [totals(100, 900)])

    def test_marks_duplicate_records_across_saved_exports_without_counting_twice(self):
        legs = nat_legs()
        result = self.bundle(inventory(transfer(), days=1), legs, [HEADER, legs[0]], gzip_last=True)
        traffic = result["paths"][0]["traffic"]
        self.assertFalse(traffic["complete"])
        self.assertEqual(traffic["days"], [totals(100, 900, unattributed_records=1)])

    def test_half_open_window_excludes_external_records_and_taints_overlapping_flows(self):
        end = START_SECONDS + DAY_SECONDS
        outside = [
            request(start=START_SECONDS - 60, end=START_SECONDS - 1),
            request(start=end, end=end + 60),
        ]
        exact_start = request(start=START_SECONDS, end=START_SECONDS + 10, bytes=19)
        data = inventory(transfer(), days=1)
        result = self.bundle(data, [*nat_legs(), exact_start, *outside])
        self.assertTrue(result["paths"][0]["traffic"]["complete"])
        self.assertEqual(result["paths"][0]["traffic"]["days"], [totals(119, 900)])

        overlaps = [
            request(start=START_SECONDS - 60, end=START_SECONDS + 10),
            request(start=end - 10, end=end),
        ]
        result = self.bundle(data, [*nat_legs(), exact_start, *outside, *overlaps])
        self.assertFalse(result["paths"][0]["traffic"]["complete"])
        self.assertEqual(result["paths"][0]["traffic"]["days"], [
            totals(119, 900, unattributed_records=2),
        ])

    def test_requires_an_in_window_record_to_observe_the_first_day(self):
        end_of_first_day = START_SECONDS + DAY_SECONDS
        second_day_flows = []
        for leg in nat_legs():
            parts = leg.split()
            parts[FIELDS.index("start")] = str(end_of_first_day + 10)
            parts[FIELDS.index("end")] = str(end_of_first_day + 20)
            second_day_flows.append(" ".join(parts))
        previous_day_delivery = delivery(-1).split()
        previous_day_delivery[FIELDS.index("start")] = str(START_SECONDS - 60)
        previous_day_delivery[FIELDS.index("end")] = str(START_SECONDS)
        data = inventory(transfer(), days=2)
        rows = [" ".join(previous_day_delivery), *second_day_flows]
        traffic = self.bundle(data, rows)["paths"][0]["traffic"]
        self.assertFalse(traffic["complete"])
        self.assertEqual(traffic["days"], [totals(), totals(100, 900)])

        traffic = self.bundle(data, [delivery(0), *rows])["paths"][0]["traffic"]
        self.assertTrue(traffic["complete"])
        self.assertEqual(traffic["days"], [totals(), totals(100, 900)])

    def test_rejects_overlapping_workload_scopes_and_conflicting_nat_inventory(self):
        other_path = transfer()
        other_path["route_table_id"] = "rtb-22222222"
        other_path["flow_filter"]["workload_ipv4_cidrs"] = ["10.0.1.0/25"]
        self.invalid(
            inventory(transfer(), other_path),
            nat_legs(),
            error="same workload and service",
        )

        other_path["flow_filter"]["workload_ipv4_cidrs"] = ["10.0.2.0/24"]
        other_path["nat_gateway_id"] = "nat-22222222"
        self.invalid(
            inventory(transfer(), other_path),
            nat_legs(),
            error="conflicting NAT identities",
        )

    def test_rejects_duplicate_route_table_service_paths_even_with_distinct_cidrs(self):
        repeated = transfer()
        repeated["flow_filter"]["workload_ipv4_cidrs"] = ["10.0.2.0/24"]
        self.invalid(inventory(transfer(), repeated), nat_legs(), error="route table")

    def test_rejects_bad_inventory_and_inconsistent_or_malformed_log_records(self):
        data = inventory(transfer())
        data["observation"]["started_at"] = "2026-01-01T00:01:00Z"
        self.invalid(data, nat_legs(), error="whole-day UTC")
        self.invalid('{"version":1,"version":2}', nat_legs(), error="repeated JSON key")

        path = transfer()
        path["service_region"] = "us-east-2"
        self.invalid(inventory(path), nat_legs(), error="in-region")
        path = transfer()
        path["flow_filter"]["workload_ipv4_cidrs"] = ["10.0.0.0/24"]
        self.invalid(inventory(path), nat_legs(), error="includes one of the NAT interface addresses")
        path = transfer()
        path["traffic"]["days"] = [totals()]
        self.invalid(inventory(path), nat_legs(), error="without pre-filled traffic counts")

        data = inventory(transfer())
        self.invalid(data, [request(account_id="999999999999")], error="conflicts with the inventory")
        self.invalid(data, [request(version=4)], error="version 5 or newer")
        self.invalid(data, [request(end=START_SECONDS)], error="ends before it starts")


if __name__ == "__main__":
    unittest.main()
