import unittest
import yaml

from IM.connectors.CloudConnector import CloudConnector


class TestCloudConnectorCloudInit(unittest.TestCase):
    def test_user_data_uses_cloud_init_user_schema(self):
        connector = object.__new__(CloudConnector)
        connector.logger = __import__("logging").getLogger("CloudConnector")
        connector.inf = None

        user_data = connector.get_cloud_init_data(
            public_key="ssh-rsa AAAATEST test-key", user="cloudadm")

        config = yaml.safe_load(user_data.removeprefix("#cloud-config\n"))
        user = config["users"][0]
        self.assertEqual(user["ssh_authorized_keys"], ["ssh-rsa AAAATEST test-key"])
        self.assertEqual(user["ssh_import_id"], ["cloudadm"])
        self.assertTrue(user["lock_passwd"])
        self.assertNotIn("ssh-authorized-keys", user)
        self.assertNotIn("ssh-import-id", user)
