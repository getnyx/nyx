import json
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path


SCRIPT = Path(__file__).with_name("bundle-index-stats.py")
START = "2026-01-01T00:00:00Z"
END = "2026-02-01T00:00:00Z"
INSERTS = 9_007_199_254_740_991


def capture(source, when, replica=False):
    return {
        "source_id": source,
        "server_version_num": 150018,
        "dbid": 16384,
        "captured_at": when,
        "postmaster_started_at": "2025-12-02T00:00:00Z",
        "stats_reset": None,
        "track_counts": True,
        "in_recovery": replica,
        "indexes": [{
            "schema": "sales",
            "table": "orders",
            "index": "orders_old_idx",
            "table_oid": 100,
            "index_oid": 101,
            "table_filenode": 102,
            "index_filenode": 103,
            "table_tablespace": 0,
            "index_tablespace": 0,
            "valid": True,
            "ready": True,
            "live": True,
            "primary": False,
            "unique": False,
            "constraint_backing": False,
            "replica_identity": False,
            "partition_related": False,
            "size_bytes": "167772160",
            "idx_scan": "200",
            "n_tup_ins": str(INSERTS),
            "n_tup_upd": "20000",
            "n_tup_hot_upd": "15000",
        }],
    }


class BundleIndexStatsTests(unittest.TestCase):
    def run_bundle(self, before, after, confirm=True):
        with tempfile.TemporaryDirectory() as tmp:
            command = [sys.executable, str(SCRIPT)]
            for side, captures in (("before", before), ("after", after)):
                for ordinal, data in enumerate(captures):
                    path = Path(tmp) / f"{side}-{ordinal}.json"
                    path.write_text(json.dumps(data), encoding="utf-8")
                    command.extend([f"--{side}", str(path)])
            if confirm:
                command.append("--confirm-observation")
            return subprocess.run(command, capture_output=True, text=True, check=False)

    def test_sums_index_scans_and_uses_primary_table_counts_exactly(self):
        initial = capture("primary", START)
        final = capture("primary", END)
        final["indexes"][0].update(
            idx_scan="207", n_tup_ins=str(INSERTS + 123), n_tup_upd="20013",
            n_tup_hot_upd="15007",
        )
        standby_start = capture("replica", "2025-12-31T23:58:00Z", replica=True)
        standby_end = capture("replica", "2026-02-01T00:02:00Z", replica=True)
        standby_end["indexes"][0].update(idx_scan="203", n_tup_ins="0")
        result = self.run_bundle([initial, standby_start], [standby_end, final])
        self.assertEqual(result.returncode, 0, result.stderr)
        artifact = json.loads(result.stdout)
        self.assertEqual(artifact["version"], 1)
        self.assertEqual(artifact["observation"]["started_at"], "2026-01-01T00:00:00+00:00")
        row = artifact["indexes"][0]
        self.assertEqual(row["idx_scan"], 10)
        self.assertEqual(row["n_tup_ins"], 123)
        self.assertEqual(row["n_tup_upd"], 13)
        self.assertEqual(row["n_tup_hot_upd"], 7)
        self.assertTrue(row["continuous"])
        self.assertNotIn("index_filenode", row)

    def test_rejects_missing_or_partial_replica_window(self):
        initial = capture("primary", START)
        final = capture("primary", END)
        late_replica = capture("replica", "2026-01-01T00:02:00Z", replica=True)
        replica_end = capture("replica", "2026-02-01T00:02:00Z", replica=True)
        for after in ([final], [final, replica_end]):
            result = self.run_bundle([initial, late_replica], after)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")

    def test_carries_cluster_designations_and_skips_unverifiable_changes(self):
        initial = capture("primary", START)
        final = capture("primary", END)
        initial["indexes"][0]["clustered"] = True
        final["indexes"][0]["clustered"] = True
        result = self.run_bundle([initial], [final])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIs(json.loads(result.stdout)["indexes"][0]["clustered"], True)

        final["indexes"][0]["clustered"] = False
        result = self.run_bundle([initial], [final])
        self.assertEqual(json.loads(result.stdout)["indexes"], [])

        del final["indexes"][0]["clustered"]
        result = self.run_bundle([initial], [final])
        self.assertEqual(json.loads(result.stdout)["indexes"], [])

        del initial["indexes"][0]["clustered"]
        result = self.run_bundle([initial], [final])
        self.assertNotIn("clustered", json.loads(result.stdout)["indexes"][0])

    def test_rejects_reset_restart_promotion_and_unconfirmed_observation(self):
        start = [capture("primary", START)]
        for field, value in (
            ("stats_reset", "2026-01-02T00:00:00Z"),
            ("postmaster_started_at", "2026-01-10T00:00:00Z"),
            ("in_recovery", True),
            ("track_counts", False),
        ):
            final = capture("primary", END)
            final[field] = value
            result = self.run_bundle(start, [final])
            self.assertEqual(result.returncode, 2, (field, result.stdout))
            self.assertEqual(result.stdout, "")
        result = self.run_bundle(start, [capture("primary", END)], confirm=False)
        self.assertEqual(result.returncode, 2)

    def test_changed_disk_identity_or_counter_never_becomes_zero_usage(self):
        for change in (
            {"index_filenode": 999},
            {"table_filenode": 999},
            {"idx_scan": "100"},
            {"constraint_backing": True},
            {"idx_scan": True},
            {"idx_scan": "not-a-number"},
        ):
            final = capture("primary", END)
            final["indexes"][0].update(change)
            result = self.run_bundle([capture("primary", START)], [final])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["indexes"], [], change)
            self.assertIn("Skipped 1 indexes", result.stderr)

    def test_missing_node_row_skips_only_that_index(self):
        before = capture("primary", START)
        after = capture("primary", END)
        other = deepcopy(before["indexes"][0])
        other.update(index_oid=116, index="orders_second_idx")
        after["indexes"].append(deepcopy(other))
        standby_before = capture("replica", START, replica=True)
        standby_after = capture("replica", END, replica=True)
        before["indexes"].append(deepcopy(other))
        result = self.run_bundle([before, standby_before], [after, standby_after])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([row["index_oid"] for row in json.loads(result.stdout)["indexes"]], [101])


if __name__ == "__main__":
    unittest.main()
