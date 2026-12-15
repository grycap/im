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

import os.path
import datetime
import json
import yaml
import logging
import threading

from IM.db import DataBase
from IM.auth import Authentication
from IM.config import Config
from IM.InfrastructureList import InfrastructureList
from radl.radl_parse import parse_radl


class Stats():

    logger = logging.getLogger('InfrastructureManager')
    """Logger object."""
    _deployment_cache = {}
    _deployment_cache_lock = threading.Lock()

    @staticmethod
    def _aggregate_site_results(infrastructures):
        """Aggregate terminal VM deployment outcomes by cloud site."""
        sites = {}
        for infrastructure in infrastructures:
            grouped = {}
            for vm in infrastructure.get("vms", []):
                key = (vm.get("cloud_type", ""), vm.get("cloud_host", ""))
                grouped.setdefault(key, []).append(vm)

            for key, vms in grouped.items():
                # A provider-side VM failure is more specific than a configuration failure.
                if any(str(vm.get("state", "")).lower() == "failed" for vm in vms):
                    reason = "site"
                elif infrastructure.get("configured") is False or any(
                        vm.get("configured") is False for vm in vms):
                    reason = "configuration"
                elif all(vm.get("configured") is True for vm in vms):
                    reason = None
                else:
                    continue

                if key not in sites:
                    sites[key] = {"cloud_type": key[0], "cloud_host": key[1], "attempts": 0,
                                  "successes": 0, "failures": 0, "failure_reasons": {},
                                  "vm_count": 0, "configured_vms": 0,
                                  "vm_states": {},
                                  "resources": {"cpu_count": 0, "gpu_count": 0, "memory_mb": 0}}
                result = sites[key]
                result["attempts"] += 1
                result["vm_count"] += len(vms)
                for vm in vms:
                    state = str(vm.get("state") or "unknown").lower()
                    result["vm_states"][state] = result["vm_states"].get(state, 0) + 1
                result["configured_vms"] += sum(1 for vm in vms if vm.get("configured") is True)
                for field in ("cpu_count", "gpu_count", "memory_mb"):
                    result["resources"][field] += sum(float(vm.get(field) or 0) for vm in vms)
                if reason:
                    result["failures"] += 1
                    result["failure_reasons"][reason] = result["failure_reasons"].get(reason, 0) + 1
                else:
                    result["successes"] += 1
        return [sites[key] for key in sorted(sites)]

    @staticmethod
    def _deserialize_deployment_data(inf_id, serialized):
        """Extract only deployment-stat fields from a serialized infrastructure."""
        data = serialized if isinstance(serialized, dict) else json.loads(serialized)
        vms = []
        for raw_vm in data.get("vm_list", []):
            vm = raw_vm if isinstance(raw_vm, dict) else json.loads(raw_vm)
            cloud = vm.get("cloud") or {}
            cloud = cloud if isinstance(cloud, dict) else json.loads(cloud)
            details = {"cloud_type": cloud.get("type", ""),
                       "cloud_host": cloud.get("server", ""),
                       "configured": vm.get("configured"),
                       "state": vm.get("state", "")}
            # RADL parsing is done only on cache miss; retain numeric resource totals, not RADL.
            if vm.get("info"):
                try:
                    vm_radl = parse_radl(vm["info"])
                    vm_system = vm_radl.systems[0]
                    details["cpu_count"] = vm_system.getValue("cpu.count") or 0
                    details["gpu_count"] = vm_system.getValue("gpu.count") or 0
                    memory = vm_system.getFeature("memory.size")
                    details["memory_mb"] = memory.getValue("M") if memory else 0
                except Exception:
                    Stats.logger.debug("Could not extract VM resources for deployment stats: %s", inf_id)
            vms.append(details)
        return {"inf_id": inf_id, "creation_date": float(data.get("creation_date", 0)),
                "configured": data.get("configured"), "ansible_configured": data.get("ansible_configured"),
                "vm_count": len(vms), "vms": vms}

    @staticmethod
    def get_deployment_stats(init_date="1970-01-01", end_date=None, auth=None):
        """Return global deployment statistics, caching processed deleted infrastructures by ID."""
        with Stats._deployment_cache_lock:
            db = DataBase(Config.DATA_DB)
            if not db.connect():
                Stats.logger.error("ERROR connecting with the database!.")
                return None
            try:
                if db.db_type == DataBase.MONGO:
                    rows = db.find("inf_list", {"deleted": 1}, {"id": True})
                    inf_ids = [row["id"] for row in rows]
                else:
                    rows = db.select("select id from inf_list where deleted = 1")
                    inf_ids = [row[0] for row in rows]

                for inf_id in inf_ids:
                    if inf_id in Stats._deployment_cache:
                        continue
                    if db.db_type == DataBase.MONGO:
                        rows = db.find("inf_list", {"id": inf_id, "deleted": 1}, {"data": True})
                        serialized = rows[0]["data"] if rows else None
                    else:
                        rows = db.select("select data from inf_list where id = %s and deleted = 1", (inf_id,))
                        serialized = rows[0][0] if rows else None
                    if serialized is None:
                        continue
                    try:
                        Stats._deployment_cache[inf_id] = Stats._deserialize_deployment_data(inf_id, serialized)
                    except Exception:
                        Stats.logger.exception("ERROR reading deleted infrastructure info for stats: %s", inf_id)

                init = datetime.datetime.strptime(init_date, "%Y-%m-%d").timestamp()
                end = None
                if end_date:
                    end = (datetime.datetime.strptime(end_date, "%Y-%m-%d") +
                           datetime.timedelta(days=1)).timestamp()
                infrastructures = [data for data in Stats._deployment_cache.values()
                                   if data["creation_date"] >= init and
                                   (end is None or data["creation_date"] < end)]
                return Stats._aggregate_site_results(infrastructures)
            finally:
                db.close()

    @staticmethod
    def _get_data(str_data, init_date=None, end_date=None):
        dic = str_data if isinstance(str_data, dict) else json.loads(str_data)
        resp = {'creation_date': ''}
        if 'creation_date' in dic and dic['creation_date']:
            creation_date = datetime.datetime.fromtimestamp(float(dic['creation_date']))
            resp['creation_date'] = creation_date.strftime("%Y-%m-%d %H:%M:%S")
            if init_date and creation_date < init_date:
                return None
            if end_date and creation_date > end_date:
                return None

        resp['tosca_name'] = ''
        if 'extra_info' in dic and dic['extra_info'] and "TOSCA" in dic['extra_info']:
            try:
                tosca = yaml.safe_load(dic['extra_info']['TOSCA'])
                resp['tosca_name'] = tosca.get("metadata", {}).get("template_name", "")
                if not resp['tosca_name']:
                    icon = tosca.get("metadata", {}).get("icon", "")
                    resp['tosca_name'] = os.path.basename(icon)[:-4]
            except Exception:
                Stats.logger.exception("Error loading TOSCA.")

        resp['vm_count'] = 0
        resp['cpu_count'] = 0
        resp['memory_size'] = 0
        resp['cloud_type'] = ''
        resp['cloud_host'] = ''
        resp['hybrid'] = False
        resp['deleted'] = True if 'deleted' in dic and dic['deleted'] else False
        for str_vm_data in dic['vm_list']:
            vm_data = str_vm_data if isinstance(str_vm_data, dict) else json.loads(str_vm_data)
            cloud_data = vm_data["cloud"] if isinstance(vm_data["cloud"], dict) else json.loads(vm_data["cloud"])

            # only get the cloud of the first VM
            if not resp['cloud_type']:
                resp['cloud_type'] = cloud_data["type"]
            if not resp['cloud_host']:
                resp['cloud_host'] = cloud_data["server"]
            elif resp['cloud_host'] != cloud_data["server"]:
                resp['hybrid'] = True

            vm_sys = parse_radl(vm_data['info']).systems[0]
            if vm_sys.getValue('cpu.count'):
                resp['cpu_count'] += vm_sys.getValue('cpu.count')
            if vm_sys.getValue('memory.size'):
                resp['memory_size'] += vm_sys.getFeature('memory.size').getValue('M')
            resp['vm_count'] += 1

        inf_auth = Authentication.deserialize(dic['auth']).getAuthInfo('InfrastructureManager')[0]
        resp['im_user'] = inf_auth.get('username')
        return resp

    @staticmethod
    def get_stats(init_date="1970-01-01", end_date=None, auth=None):
        """
        Get the statistics from the IM DB.

        Args:

        - init_date(str): Only will be returned infrastructure created afther this date.
        - end_date(str): Only will be returned infrastructure created afther this date.
        - auth(Authentication): parsed authentication tokens.

        Return: a list of dict with the stats with the following format:
            {'creation_date': '2022-03-07 13:16:14',
             'tosca_name': 'kubernetes',
             'vm_count': 2,
             'cpu_count': 4,
             'memory_size': 1024,
             'cloud_type': 'OSCAR',
             'cloud_host': 'sharp-elbakyan5.im.grycap.net',
             'hybrid': False,
             'im_user': '__OPENID__mcaballer',
             'inf_id': '1',
             'deleted': False,
             'last_date': '2022-03-23 10:00:00'}
        """
        stats = []
        db = DataBase(Config.DATA_DB)
        if db.connect():
            if db.db_type == DataBase.MONGO:
                filt = InfrastructureList._gen_filter_from_auth(auth)
                filt["data.creation_date"] = {"$gte": datetime.datetime.strptime(init_date, "%Y-%m-%d").timestamp()}
                if end_date:
                    filt["data.creation_date"]["$lte"] = datetime.datetime.strptime(end_date, "%Y-%m-%d").timestamp()
                res = db.find("inf_list", filt, {"id": True, "data": True, "date": True}, [('id', -1)])
            else:
                like, like_params = InfrastructureList._gen_where_from_auth(auth)
                where = ""
                if like:
                    where += "where (%s)" % like
                query = "select data, date, id from inf_list %s order by rowid desc" % where  # nosec
                if like_params:
                    res = db.select(query, tuple(like_params))
                else:
                    res = db.select(query)

            init = datetime.datetime.strptime(init_date, "%Y-%m-%d")
            end = datetime.datetime.strptime(end_date, "%Y-%m-%d") if end_date else None
            for elem in res:
                if db.db_type == DataBase.MONGO:
                    data = elem["data"]
                    date = elem["date"]
                    if date and not isinstance(date, datetime.datetime):
                        date = datetime.datetime.fromtimestamp(elem["date"])
                    inf_id = elem["id"]
                else:
                    data = elem[0]
                    date = elem[1]
                    # SQLite date is stored as string
                    if date and isinstance(date, str) and len(date) == 10:
                        date = datetime.datetime.strptime(date, "%Y-%m-%d")
                    inf_id = elem[2]
                try:
                    res = Stats._get_data(data, init, end)
                    if res:
                        res['inf_id'] = inf_id
                        res['last_date'] = date.strftime("%Y-%m-%d %H:%M:%S")
                        stats.append(res)
                except Exception:
                    Stats.logger.exception("ERROR reading infrastructure info from Inf ID: %s" % inf_id)
            db.close()
            return stats
        else:
            Stats.logger.error("ERROR connecting with the database!.")
            return None
