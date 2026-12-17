
# IM - Infrastructure Manager
# Copyright (C) 2011 - GRyCAP - Universitat Politecnica de Valencia
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

import sys
import time
import logging
import threading
import json

from collections import OrderedDict
from IM.db import DataBase
from IM.config import Config
import IM.InfrastructureInfo


class InfrastructureList():
    """
    Class to manage the list of infrastructures and the serialization of the data
    """

    infrastructure_list = OrderedDict({})
    """Map from string to :py:class:`InfrastructureInfo`."""

    logger = logging.getLogger('InfrastructureManager')
    """Logger object."""

    _lock = threading.Lock()
    """Threading Lock to avoid concurrency problems."""

    _pending_to_save = set()
    """
    Set of infrastructures pending to save to DB.
    For infras that have not been saved due to some DB error.
    """

    @staticmethod
    def add_infrastructure(inf):
        """Add a new Infrastructure."""

        with InfrastructureList._lock:
            if inf.id in InfrastructureList.infrastructure_list:
                raise Exception("Trying to add an existing infrastructure ID.")
            else:
                InfrastructureList.infrastructure_list[inf.id] = inf

    @staticmethod
    def remove_inf(del_inf):
        """Remove destroyed infrastructure."""

        with InfrastructureList._lock:
            if del_inf.id in InfrastructureList.infrastructure_list:
                del InfrastructureList.infrastructure_list[del_inf.id]

    @staticmethod
    def get_inf_ids(auth=None):
        """ Get the IDs of the Infrastructures """
        db_inf_ids = InfrastructureList._get_inf_ids_from_db(auth)
        with InfrastructureList._lock:
            mem_infs = {inf.id: inf for inf in InfrastructureList.infrastructure_list.values() if not inf.has_expired()}
        # In case that some DB error, also get IDs from memory
        mem_inf_ids = [inf.id for inf in mem_infs.values() if auth is None or inf.is_authorized(auth)]
        if auth:
            inf_ids = []
            for inf_id in db_inf_ids:
                # First check if we have it in memory
                inf = mem_infs.get(inf_id)
                if not inf:
                    res = InfrastructureList._get_data_from_db(Config.DATA_DB, inf_id, auth)
                    inf = res.get(inf_id) if res else None
                # Confirm that auth is authorized
                if inf and inf.is_authorized(auth):
                    inf_ids.append(inf.id)
        else:
            inf_ids = db_inf_ids

        return list(OrderedDict.fromkeys(inf_ids + mem_inf_ids))

    @staticmethod
    def get_infrastructure(inf_id):
        """ Get the infrastructure object """
        with InfrastructureList._lock:
            inf = InfrastructureList.infrastructure_list.get(inf_id)
            if inf and not inf.has_expired():
                inf.touch()
                return inf

        if inf_id in InfrastructureList.get_inf_ids():
            # Load the data from DB:
            res = InfrastructureList._get_data_from_db(Config.DATA_DB, inf_id)
            if res:
                inf = res.get(inf_id)
                if inf:
                    with InfrastructureList._lock:
                        InfrastructureList.infrastructure_list[inf_id] = inf
                    return inf
                return None
            else:
                return None
        else:
            InfrastructureList.logger.warning("%s not in list of Inf IDs." % inf_id)
            return None

    @staticmethod
    def stop():
        """ Stop securely the IM service """
        # Acquire the lock to avoid writing data to the DATA_FILE
        with InfrastructureList._lock:
            # Stop all the Ctxt threads of the Infrastructures
            for inf in InfrastructureList.infrastructure_list.values():
                inf.stop()

    @staticmethod
    def load_data():
        """ Load Data from DB """
        try:
            inf_list = InfrastructureList._get_data_from_db(Config.DATA_DB)
            with InfrastructureList._lock:
                InfrastructureList.infrastructure_list = inf_list
        except Exception as ex:
            InfrastructureList.logger.exception("ERROR loading data. Correct or delete it!!")
            sys.stderr.write("ERROR loading data: " + str(ex) + ".\nCorrect or delete it!! ")
            sys.exit(-1)

    @staticmethod
    def save_data(inf_id=None):
        """
        Save data to DB

        Args:

        - inf_id(str): ID of the infrastructure to save. If None all will be saved.
        """
        with InfrastructureList._lock:
            pending_to_save = list(InfrastructureList._pending_to_save)
            if pending_to_save:
                for elem in pending_to_save:
                    InfrastructureList.logger.debug("Trying to save pending Inf ID: %s" % elem)
            InfrastructureList._pending_to_save.add(inf_id)
            to_save = set(InfrastructureList._pending_to_save)

        for elem in to_save:
            try:
                with InfrastructureList._lock:
                    if elem is None:
                        inf_list = OrderedDict(InfrastructureList.infrastructure_list)
                    elif elem in InfrastructureList.infrastructure_list:
                        inf_list = {elem: InfrastructureList.infrastructure_list[elem]}
                    else:
                        inf_list = {}

                res = InfrastructureList._save_data_to_db(Config.DATA_DB, inf_list, elem)

                with InfrastructureList._lock:
                    if res and elem in InfrastructureList._pending_to_save:
                        InfrastructureList._pending_to_save.remove(elem)
                if not res:
                    InfrastructureList.logger.error("ERROR saving data.\nChanges not stored!!")
                    sys.stderr.write("ERROR saving data.\nChanges not stored!!")
            except Exception as ex:
                InfrastructureList.logger.exception("ERROR saving data. Changes not stored!!")
                sys.stderr.write("ERROR saving data: " + str(ex) + ".\nChanges not stored!!")

    @staticmethod
    def init_table():
        """ Creates de database """
        db = DataBase(Config.DATA_DB)
        if not db.connect():
            InfrastructureList.logger.error("ERROR connecting with the database!.")
            return False

        try:
            table_exists = db.table_exists("inf_list")
            if not table_exists:
                InfrastructureList.logger.debug("Creating the IM database!.")
                if db.db_type == DataBase.MYSQL:
                    db.execute("CREATE TABLE inf_list(rowid INTEGER NOT NULL AUTO_INCREMENT UNIQUE,"
                               " id VARCHAR(255) PRIMARY KEY, deleted INTEGER, date TIMESTAMP, data LONGTEXT,"
                               " auth TEXT, FULLTEXT(auth), INDEX(deleted))")
                elif db.db_type == DataBase.SQLITE:
                    db.execute("CREATE TABLE inf_list(id VARCHAR(255) PRIMARY KEY, deleted INTEGER,"
                               " date TIMESTAMP, data TEXT, auth TEXT)")
                elif db.db_type == DataBase.MONGO:
                    db.connection.create_collection("inf_list")

            if db.db_type == DataBase.MONGO:
                # Replace a legacy non-unique index on id before enforcing uniqueness.
                collection = db.connection["inf_list"]
                for name, index in collection.index_information().items():
                    if index.get("key") == [("id", 1)] and not index.get("unique", False):
                        collection.drop_index(name)
                # Existing duplicate IDs make this fail, preventing unsafe startup.
                collection.create_index([("id", 1)], unique=True)
                collection.create_index([("deleted", 1)])
                collection.create_index([("auth", 1)])
            return True
        except Exception:
            InfrastructureList.logger.exception("ERROR initializing the infrastructure database/indexes.")
            return False
        finally:
            db.close()

    @staticmethod
    def _get_data_from_db(db_url, inf_id=None, auth=None):
        """
        Get data from DB.
        If no inf_id specified all Infrastructures are loaded.
        If auth is specified only auth data will be loaded.
        """
        if InfrastructureList.init_table():
            db = DataBase(db_url)
            if db.connect():
                try:
                    inf_list = {}
                    data_field = "data"
                    if auth:
                        data_field = "auth"
                    if inf_id:
                        if db.db_type == DataBase.MONGO:
                            res = db.find("inf_list", {"id": inf_id}, {data_field: True, "deleted": True})
                        else:
                            res = db.select("select " + data_field + ",deleted from inf_list where id = %s",  # nosec
                                            (inf_id,))
                    else:
                        if db.db_type == DataBase.MONGO:
                            res = db.find("inf_list", {"deleted": 0},
                                          {data_field: True, "deleted": True}, [('_id', -1)])
                        else:
                            res = db.select("select " + data_field + ",deleted from inf_list where deleted = 0"  # nosec
                                            " order by rowid desc")
                    if len(res) > 0:
                        for elem in res:
                            if db.db_type == DataBase.MONGO:
                                data = elem[data_field]
                                deleted = elem["deleted"]
                            else:
                                data = elem[0]
                                deleted = elem[1]
                            try:
                                if auth:
                                    inf = IM.InfrastructureInfo.InfrastructureInfo.deserialize_auth(inf_id,
                                                                                                    deleted,
                                                                                                    data)
                                else:
                                    inf = IM.InfrastructureInfo.InfrastructureInfo.deserialize(data)
                                inf_list[inf.id] = inf
                            except Exception:
                                InfrastructureList.logger.exception(
                                    "ERROR reading infrastructure from database, ignoring it!.")
                    else:
                        msg = ""
                        if inf_id:
                            msg = " for inf ID: %s" % inf_id
                        InfrastructureList.logger.warning("No data in database%s!." % msg)

                    return inf_list
                finally:
                    db.close()
            else:
                InfrastructureList.logger.error("ERROR connecting with the database!.")
                return {}
        else:
            InfrastructureList.logger.error("ERROR connecting with the database!.")
            return {}

    @staticmethod
    def _save_data_to_db(db_url, inf_list, inf_id=None):
        if not inf_list or (inf_id and inf_id not in inf_list):
            InfrastructureList.logger.info("No data to save to the database!.")
            return True
        db = DataBase(db_url)
        if db.connect():
            try:
                infs_to_save = inf_list
                if inf_id:
                    infs_to_save = {inf_id: inf_list[inf_id]}

                all_saved = True
                for inf in infs_to_save.values():
                    data = inf.serialize()
                    if db.db_type == DataBase.MONGO:
                        res = db.replace("inf_list", {"id": inf.id}, {"id": inf.id, "deleted": int(inf.deleted),
                                                                      "data": data, "date": time.time(),
                                                                      "auth": inf.auth.serialize()})
                    else:
                        res = db.execute("replace into inf_list (id, deleted, data, date, auth)"
                                         " values (%s, %s, %s, now(), %s)",
                                         (inf.id, int(inf.deleted), json.dumps(data),
                                          json.dumps(inf.auth.serialize())))
                    all_saved = all_saved and bool(res)

                return all_saved
            finally:
                db.close()
        else:
            InfrastructureList.logger.error("ERROR connecting with the database!.")
            return None

    @staticmethod
    def _gen_where_from_auth(auth):
        clauses = []
        params = []
        if auth:
            for elem in auth.getAuthInfo('InfrastructureManager'):
                if elem.get("admin"):
                    return "", []
                if elem.get("username"):
                    user = elem.get("username")

                    def escape_like(value):
                        return value.replace("!", "!!").replace("%", "!%").replace("_", "!_")

                    if IM.InfrastructureInfo.InfrastructureInfo.OPENID_USER_PREFIX in user:
                        clauses.append("(auth like %s escape '!')")
                        params.append('%%"%s"%%' % escape_like(elem.get("username")))
                    else:
                        clauses.append("(auth like %s escape '!' and auth like %s escape '!')")
                        params.append('%%"%s"%%' % escape_like(elem.get("username")))
                        params.append('%%"%s"%%' % escape_like(elem.get("password")))

        return " or ".join(clauses), params

    @staticmethod
    def _gen_filter_from_auth(auth):
        usernames = []
        if auth:
            for elem in auth.getAuthInfo('InfrastructureManager'):
                if elem.get("admin"):
                    return {}
                if elem.get("username"):
                    usernames.append((elem.get("username"), elem.get("password")))

        if usernames:
            elems = []
            for user, passwd in usernames:
                elem = {
                    "auth": {
                        "$elemMatch": {"username": user}
                    }
                }
                if IM.InfrastructureInfo.InfrastructureInfo.OPENID_USER_PREFIX not in user:
                    elem["auth"]["$elemMatch"]["password"] = passwd
                elems.append(elem)
            return {"$or": elems}
        else:
            return {}

    @staticmethod
    def _get_inf_ids_from_db(auth=None):
        try:
            db = DataBase(Config.DATA_DB)
            if db.connect():
                try:
                    inf_list = []
                    if db.db_type == DataBase.MONGO:
                        filt = InfrastructureList._gen_filter_from_auth(auth)
                        filt["deleted"] = 0
                        res = db.find("inf_list", filt, {"id": True}, [('_id', -1)])
                    else:
                        like, like_params = InfrastructureList._gen_where_from_auth(auth)
                        if like:
                            where = "where deleted = 0 and (%s)" % like
                        else:
                            where = "where deleted = 0"
                        query = "select id from inf_list %s order by rowid desc" % where  # nosec
                        if like_params:
                            res = db.select(query, tuple(like_params))
                        else:
                            res = db.select(query)
                    for elem in res:
                        if db.db_type == DataBase.MONGO:
                            inf_list.append(elem['id'])
                        else:
                            inf_list.append(elem[0])

                    return inf_list
                finally:
                    db.close()
            else:
                InfrastructureList.logger.error("ERROR connecting with the database!.")
                return []
        except Exception:
            InfrastructureList.logger.exception("ERROR loading data. Correct or delete it!!")
            return []

    @staticmethod
    def _reinit():
        """Restart the class attributes to initial values."""
        InfrastructureList.infrastructure_list = OrderedDict({})
        InfrastructureList._lock = threading.Lock()
        db = DataBase(Config.DATA_DB)
        if db.connect():
            if db.db_type == DataBase.MONGO:
                db.delete("inf_list", {})
            else:
                db.execute("delete from inf_list")
            db.close()
