#!/usr/bin/env python3
"""Aggregate saved zonal NAT gateway VPC Flow Logs for a Nyx transfer review."""

import argparse
import datetime as dt
import gzip
import hashlib
import ipaddress
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path


DAY = 86_400
MAX_BYTES = (1 << 64) - 1
FIELDS = (
    "version account-id region vpc-id interface-id start end type flow-direction action "
    "log-status srcaddr dstaddr pkt-srcaddr pkt-dstaddr pkt-src-aws-service pkt-dst-aws-service "
    "protocol srcport dstport bytes"
).split()
SERVICES = {"s3": "S3", "dynamodb": "DYNAMODB"}


def valid_id(value, prefix):
    return isinstance(value, str) and re.fullmatch(prefix + r"-(?:[0-9a-f]{8}|[0-9a-f]{17})", value) is not None


def integer(text):
    if not re.fullmatch(r"[0-9]{1,20}", text):
        raise ValueError("Expected a flow-log unsigned integer.")
    return int(text)


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("The inventory contains a repeated JSON key.")
    return result


def invalid_number(_text):
    raise ValueError("Expected a finite JSON number.")


def midnight(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T00:00:00Z", value):
        raise ValueError("The inventory must use whole-day UTC observation boundaries with a Z suffix.")
    return int(dt.datetime.fromisoformat(value[:-1] + "+00:00").timestamp())


def ipv4_set(values, parse):
    if not isinstance(values, list) or not values or not all(isinstance(value, str) for value in values):
        raise ValueError("Expected nonempty lists of IPv4 addresses or CIDRs in flow_filter.")
    parsed = tuple(map(parse, values))
    if len(set(parsed)) != len(parsed):
        raise ValueError("A flow filter repeats an IPv4 address or CIDR.")
    return parsed


@dataclass
class Capture:
    path: dict
    nat: frozenset
    workloads: tuple
    service_ranges: tuple
    service_tag: str
    days: list
    observed_days: set = field(default_factory=set)
    records: set = field(default_factory=set)

    def snapshot(self):
        traffic = self.path["traffic"]
        complete = (traffic.get("complete") is True and len(self.observed_days) == len(self.days)
                    and all(not (row["skipped_records"] or row["unattributed_records"]) for row in self.days))
        return {**self.path, "traffic": {**traffic, "days": self.days, "complete": complete}}

    def count(self, day, field_name, amount=1):
        total = self.days[day][field_name] + amount
        if total > MAX_BYTES:
            raise ValueError("A daily transfer count exceeds the unsigned 64-bit range.")
        self.days[day][field_name] = total


def read_inventory(inventory):
    if (not isinstance(inventory, dict) or inventory.get("kind") != "cloud.aws.transfer"
            or type(inventory.get("version")) is not int or inventory["version"] != 1):
        raise ValueError("Expected a version 1 cloud.aws.transfer inventory.")
    account, region = inventory.get("account_id"), inventory.get("region")
    if (not isinstance(account, str) or not re.fullmatch(r"[0-9]{12}", account)
            or not isinstance(region, str) or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)+-[0-9]+", region)):
        raise ValueError("Expected an AWS account ID and AWS region.")
    observation = inventory.get("observation")
    if not isinstance(observation, dict):
        raise ValueError("Expected an AWS transfer observation window.")
    start, end = midnight(observation.get("started_at")), midnight(observation.get("ended_at"))
    days = (end - start) // DAY
    if days <= 0:
        raise ValueError("The observation end must follow its start.")
    paths = inventory.get("paths")
    if not isinstance(paths, list) or not paths:
        raise ValueError("Expected one or more AWS transfer paths.")

    by_interface = {}
    captures = []
    path_ids = set()
    for path in paths:
        if (not isinstance(path, dict) or path.get("service") not in ("s3", "dynamodb")
                or path.get("service_region") != region
                or not valid_id(path.get("vpc_id"), "vpc") or not valid_id(path.get("route_table_id"), "rtb")
                or not valid_id(path.get("nat_gateway_id"), "nat") or not valid_id(path.get("nat_interface_id"), "eni")):
            raise ValueError("Expected a named zonal NAT path for an in-region S3 or DynamoDB service.")
        identity = (path["route_table_id"], path["service"])
        if identity in path_ids:
            raise ValueError("Two paths describe the same route table and AWS service.")
        path_ids.add(identity)
        selector = path.get("flow_filter")
        if not isinstance(selector, dict) or selector.keys() != {"nat_private_ipv4", "workload_ipv4_cidrs", "service_ipv4_cidrs"}:
            raise ValueError("Expected NAT addresses, workload CIDRs, and service CIDRs in flow_filter.")
        nat = frozenset(ipv4_set(selector["nat_private_ipv4"], ipaddress.IPv4Address))
        workloads = ipv4_set(selector["workload_ipv4_cidrs"], ipaddress.IPv4Network)
        service_ranges = ipv4_set(selector["service_ipv4_cidrs"], ipaddress.IPv4Network)
        if any(address in network for address in nat for network in workloads):
            raise ValueError("The workload scope includes one of the NAT interface addresses.")
        if any(source.overlaps(destination) for source in workloads for destination in service_ranges):
            raise ValueError("The workload and AWS service CIDRs overlap.")
        traffic = path.get("traffic")
        if (not isinstance(traffic, dict) or "days" in traffic
                or traffic.get("source") != "aws_vpc_flow_logs"
                or traffic.get("counting_point") != "zonal_nat_workload_side"
                or traffic.get("complete") is not None and type(traffic["complete"]) is not bool):
            raise ValueError("Expected saved workload-side VPC Flow Logs provenance without pre-filled traffic counts.")
        counters = [dict(request_bytes=0, response_bytes=0, skipped_records=0, unattributed_records=0) for _ in range(days)]
        capture = Capture({key: val for key, val in path.items() if key != "flow_filter"},
                          nat, workloads, service_ranges, SERVICES[path["service"]], counters)
        interface = path["nat_interface_id"]
        sibling_captures = by_interface.setdefault(interface, [])
        for sibling in sibling_captures:
            if (sibling.nat != nat or sibling.path["vpc_id"] != path["vpc_id"]
                    or sibling.path["nat_gateway_id"] != path["nat_gateway_id"]):
                raise ValueError("The inventory attaches conflicting NAT identities to an interface.")
            if sibling.service_tag == capture.service_tag and any(
                left.overlaps(right) for left in workloads for right in sibling.workloads
            ):
                raise ValueError("Two transfer paths cover the same workload and service on one NAT interface.")
        sibling_captures.append(capture)
        captures.append(capture)
    return start, end, by_interface, captures


def count_record(parts, inventory, start, end, interfaces):
    (_, account, region, vpc, interface, first, last, packet_type, direction, action,
     status, src, dst, packet_src, packet_dst, service_src, service_dst, protocol, src_port,
     dst_port, byte_count) = parts
    captures = interfaces.get(interface)
    if captures is None:
        return
    # Requester-managed interfaces can report an unknown account owner.
    scope = ("-" if account == "unknown" else account, region, vpc)
    expected_scope = (inventory["account_id"], inventory["region"], captures[0].path["vpc_id"])
    if any(value not in (expected, "-") for value, expected in zip(scope, expected_scope)):
        raise ValueError("A NAT interface record conflicts with the inventory account, region, or VPC.")
    first, last = integer(first), integer(last)
    if first > last:
        raise ValueError("A flow log record ends before it starts.")
    if first >= end or last < start:
        return
    day = (max(first, start) - start) // DAY
    # A record from before the window can taint overlapping counts, but
    # cannot establish that a day has a record from within the window.
    if first >= start:
        for capture in captures:
            capture.observed_days.add(day)
    if status == "NODATA":
        return
    if status == "SKIPDATA":
        for capture in captures:
            capture.count(day, "skipped_records")
        return
    if status != "OK":
        raise ValueError("Unrecognized VPC Flow Logs delivery status.")
    if action == "REJECT" or packet_type == "IPv6":
        return
    if action != "ACCEPT" or packet_type != "IPv4" or direction not in ("ingress", "egress"):
        for capture in captures:
            capture.count(day, "unattributed_records")
        return
    if scope != expected_scope:
        for capture in captures:
            capture.count(day, "unattributed_records")
        return

    try:
        src, dst, packet_src, packet_dst = map(ipaddress.IPv4Address, (src, dst, packet_src, packet_dst))
    except ValueError:
        for capture in captures:
            capture.count(day, "unattributed_records")
        return

    nat = captures[0].nat
    if direction == "ingress":
        clients, remote, service, service_port = (src, packet_src), packet_dst, service_dst, dst_port
        proven = dst in nat and src == packet_src
        field_name = "request_bytes"
    else:
        clients, remote, service, service_port = (dst, packet_dst), packet_src, service_src, src_port
        proven = src in nat and dst == packet_dst
        field_name = "response_bytes"
    for capture in captures:
        if not any(client in network for client in clients for network in capture.workloads):
            continue
        if not any(remote in network for network in capture.service_ranges):
            continue
        if (not proven or service != capture.service_tag or protocol != "6" or service_port != "443"
                or first < start or last >= end):
            capture.count(day, "unattributed_records")
            continue
        try:
            amount = integer(byte_count)
            if not 0 < amount <= MAX_BYTES or any(integer(port) > 65535 for port in (src_port, dst_port)):
                raise ValueError("Invalid IPv4 flow counters or port fields.")
        except ValueError:
            capture.count(day, "unattributed_records")
            continue
        identity = hashlib.blake2b(" ".join(parts).encode(), digest_size=16).digest()
        if identity in capture.records:
            capture.count(day, "unattributed_records")
            continue
        capture.records.add(identity)
        capture.count(day, field_name, amount)


def bundle(inventory, flow_logs):
    start, end, interfaces, captures = read_inventory(inventory)
    for file in flow_logs:
        open_log = gzip.open if file.suffix == ".gz" else open
        with open_log(file, "rt", encoding="utf-8") as stream:
            for number, line in enumerate(stream, 1):
                parts = line.split()
                if not parts or parts == FIELDS:
                    continue
                try:
                    if len(parts) != len(FIELDS) or integer(parts[0]) < 5:
                        raise ValueError("Expected the documented version 5 or newer flow log format.")
                    count_record(parts, inventory, start, end, interfaces)
                except ValueError as error:
                    raise ValueError(f"Flow log line {number} is invalid. {error}") from error
    return {**inventory, "paths": [capture.snapshot() for capture in captures]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path, help="AWS transfer inventory with flow_filter entries")
    parser.add_argument("flow_logs", nargs="+", type=Path, help="Text or gzip zonal NAT interface VPC Flow Logs")
    args = parser.parse_args()
    try:
        with args.inventory.open(encoding="utf-8") as source:
            inventory = json.load(source, object_pairs_hook=unique_object, parse_constant=invalid_number)
        snapshot = bundle(inventory, args.flow_logs)
        json.dump(snapshot, sys.stdout, indent=2, allow_nan=False)
        print()
    except (OSError, ValueError, OverflowError, EOFError) as error:
        parser.exit(2, f"Could not build AWS transfer snapshot. {error}\n")


if __name__ == "__main__":
    main()
