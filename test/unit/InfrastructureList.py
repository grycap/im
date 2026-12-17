import unittest
from unittest.mock import MagicMock, patch

from IM.InfrastructureList import InfrastructureList
from IM.db import DataBase


class TestInfrastructureListMongoIndexes(unittest.TestCase):
    @patch("IM.InfrastructureList.DataBase")
    def test_init_table_ensures_unique_id_index_for_existing_collection(self, database_class):
        database_class.MONGO = DataBase.MONGO
        db = MagicMock()
        db.connect.return_value = True
        db.table_exists.return_value = True
        db.db_type = DataBase.MONGO
        collection = MagicMock()
        db.connection.__getitem__.return_value = collection
        database_class.return_value = db

        self.assertTrue(InfrastructureList.init_table())

        collection.create_index.assert_any_call([("id", 1)], unique=True)
        collection.create_index.assert_any_call([("deleted", 1)])
        collection.create_index.assert_any_call([("auth", 1)])
        db.close.assert_called_once_with()

    @patch("IM.InfrastructureList.DataBase")
    def test_init_table_fails_if_existing_ids_prevent_unique_index(self, database_class):
        database_class.MONGO = DataBase.MONGO
        db = MagicMock()
        db.connect.return_value = True
        db.table_exists.return_value = True
        db.db_type = DataBase.MONGO
        collection = MagicMock()
        collection.create_index.side_effect = RuntimeError("duplicate key")
        db.connection.__getitem__.return_value = collection
        database_class.return_value = db

        self.assertFalse(InfrastructureList.init_table())
        db.close.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
