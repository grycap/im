import json
import unittest
from unittest.mock import MagicMock, patch

from IM.Stats import Stats


class TestDeploymentStats(unittest.TestCase):
    def test_deleted_infrastructure_is_processed_once_and_cached_by_id(self):
        Stats._deployment_cache.clear()
        db = MagicMock()
        db.connect.return_value = True
        db.db_type = "SQLite"
        serialized = {
            "creation_date": 1577836800,
            "configured": True,
            "vm_list": [{"cloud": {"type": "OpenStack", "server": "site-a"},
                         "configured": True, "state": "configured"}],
        }
        db.select.side_effect = [[("inf-1",)], [(json.dumps(serialized),)], [("inf-1",)]]
        try:
            with patch("IM.Stats.DataBase", return_value=db):
                first = Stats.get_deployment_stats("2020-01-01", None)
                second = Stats.get_deployment_stats("2020-01-01", None)
            self.assertEqual(first, second)
            self.assertEqual(first[0]["attempts"], 1)
            self.assertEqual(first[0]["vm_count"], 1)
            self.assertEqual(first[0]["vm_states"]["configured"], 1)
            self.assertEqual(first[0]["configured_vms"], 1)
            # The deleted IDs are listed on each request, but the serialized INF is loaded once.
            self.assertEqual(db.select.call_count, 3)
            self.assertIn("deleted = 1", db.select.call_args_list[0][0][0])
            self.assertIn("deleted = 1", db.select.call_args_list[1][0][0])
        finally:
            Stats._deployment_cache.clear()

    def test_aggregate_terminal_results_by_cloud_site(self):
        results = Stats._aggregate_site_results([
            {"inf_id": "i1", "vms": [
                {"cloud_type": "OpenStack", "cloud_host": "site-a", "configured": True, "state": "configured"},
                {"cloud_type": "OpenStack", "cloud_host": "site-a", "configured": False, "state": "running"},
                {"cloud_type": "OpenStack", "cloud_host": "site-a", "configured": None, "state": "running"},
                {"cloud_type": "OpenStack", "cloud_host": "site-b", "configured": False, "state": "failed"},
            ]},
            {"inf_id": "i2", "configured": False, "vms": [
                {"cloud_type": "OpenStack", "cloud_host": "site-c", "configured": True, "state": "configured"},
            ]},
        ])
        self.assertEqual([row["attempts"] for row in results], [1, 1, 1])
        self.assertEqual([row["failure_reasons"] for row in results], [
            {"configuration": 1}, {"site": 1}, {"configuration": 1}])
        self.assertEqual(results[0]["vm_count"], 3)
        self.assertEqual(results[0]["vm_states"], {"configured": 1, "running": 2})
        self.assertEqual(results[0]["configured_vms"], 1)
        self.assertEqual(results[0]["resources"], {
            "cpu_count": 0, "gpu_count": 0, "memory_mb": 0})
        self.assertEqual(results[1]["vm_states"], {"failed": 1})


if __name__ == "__main__":
    unittest.main()
