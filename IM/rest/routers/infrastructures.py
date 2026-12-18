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

import logging

from typing import Literal, Optional

from fastapi import Request, Response, HTTPException, Query, Depends, APIRouter, Header

from IM.InfrastructureInfo import IncorrectVMException, DeletedVMException, IncorrectStateException
from IM.InfrastructureList import InfrastructureList
from IM.InfrastructureManager import (InfrastructureManager, DeletedInfrastructureException,
                                      IncorrectInfrastructureException, UnauthorizedUserException,
                                      InvaliddUserException, DisabledFunctionException)
from IM.auth import Authentication
from IM.ssh_bootstrap import SSHBootstrap
from IM import get_ex_error
from IM.tosca.Tosca import Tosca
from IM.rest.models import InfrastructureState, UriList, Uri, Deployment
from IM.rest import STANDARD_RESPONSES, DELETE_RESPONSES
from IM.rest.routers import (get_auth_header, authenticate_request, get_media_type, format_output,
                             parse_auth, return_error, parse_deployment, run_blocking)

logger = logging.getLogger('InfrastructureManager')


router = APIRouter()


@router.get("/infrastructures",
            tags=["Infrastructures"],
            summary="Get infrastructure List",
            response_model=UriList,
            responses=STANDARD_RESPONSES)
async def get_infrastructure_list(
    request: Request,
    auth: Authentication = Depends(get_auth_header)
):
    """Get infrastructure list"""
    try:
        inf_ids = await run_blocking(InfrastructureManager.GetInfrastructureList, auth)
        res = []
        for inf_id in inf_ids:
            res.append(f"{str(request.base_url).rstrip('/')}/infrastructures/{inf_id}")
        return format_output(request, res, "text/uri-list", "uri-list", "uri")
    except InvaliddUserException as ex:
        return return_error(request, 401, "Error Getting Inf. List: %s" % get_ex_error(ex))
    except UnauthorizedUserException as ex:
        return return_error(request, 400, "Error Getting Inf. List: %s" % get_ex_error(ex))
    except Exception as ex:
        logger.exception("Error Getting Inf. List")
        return return_error(request, 400, "Error Getting Inf. List: %s" % get_ex_error(ex))


@router.post("/infrastructures",
             tags=["Infrastructures"],
             summary="Create new infrastructure",
             response_model=Uri,
             responses=STANDARD_RESPONSES)
async def create_infrastructure(
    request: Request,
    auth: Authentication = Depends(authenticate_request),
    deployment: Deployment = Depends(parse_deployment),
    async_call: bool = Query(False, alias="async"),
    dry_run: bool = Query(False)
):
    """Create new infrastructure"""
    try:
        if dry_run:
            res = await run_blocking(InfrastructureManager.EstimateResouces, deployment.radl_data, auth)
            return format_output(request, res, "application/json")
        else:
            inf_id = await run_blocking(InfrastructureManager.CreateInfrastructure,
                                        deployment.radl_data, auth, async_call)

            # Store the TOSCA document
            if deployment.tosca_data:
                sel_inf = await run_blocking(InfrastructureManager.get_infrastructure, inf_id, auth)
                sel_inf.extra_info['TOSCA'] = deployment.tosca_data

            res = f"{str(request.base_url).rstrip('/')}/infrastructures/{inf_id}"
            return format_output(request, res, "text/uri-list", "uri", extra_headers={'InfID': inf_id})
    except InvaliddUserException as ex:
        return return_error(request, 401, "Error Creating Inf.: %s" % get_ex_error(ex))
    except DisabledFunctionException as ex:
        return return_error(request, 403, "Error Creating Inf.: %s" % get_ex_error(ex))
    except HTTPException:
        raise
    except Exception as ex:
        logger.exception("Error Creating Inf.")
        return return_error(request, 400, "Error Creating Inf.: %s" % get_ex_error(ex))


@router.put("/infrastructures",
            tags=["Infrastructures"],
            summary="Import infrastructure",
            response_model=Uri,
            responses=STANDARD_RESPONSES)
async def import_infrastructure(
    request: Request,
    auth: Authentication = Depends(get_auth_header)
):
    """Import infrastructure"""
    try:
        content_type = get_media_type(request, 'Content-Type')
        body = await request.body()
        data = body.decode("utf-8")

        if content_type:
            if "application/json" not in content_type:
                raise HTTPException(status_code=415, detail="Unsupported Media Type %s" % content_type)

        new_id = await run_blocking(InfrastructureManager.ImportInfrastructure, data, auth)
        res = f"{str(request.base_url).rstrip('/')}/infrastructures/{new_id}"
        return format_output(request, res, "text/uri-list", "uri")
    except InvaliddUserException as ex:
        return return_error(request, 401, "Error Importing Inf.: %s" % get_ex_error(ex))
    except DisabledFunctionException as ex:
        return return_error(request, 403, "Error Importing Inf.: %s" % get_ex_error(ex))
    except Exception as ex:
        logger.exception("Error Importing Inf.")
        return return_error(request, 400, "Error Importing Inf.: %s" % get_ex_error(ex))


@router.get("/infrastructures/{infid}",
            tags=["Infrastructures"],
            summary="Get infrastructure information",
            response_model=UriList,
            responses=STANDARD_RESPONSES)
async def get_infrastructure_info(
    request: Request,
    infid: str,
    auth: Authentication = Depends(get_auth_header)
):
    """Get infrastructure information"""
    try:
        vm_ids = await run_blocking(InfrastructureManager.GetInfrastructureInfo, infid, auth)
        res = []
        for vm_id in vm_ids:
            res.append(f"{str(request.base_url).rstrip('/')}/infrastructures/{infid}/vms/{vm_id}")
        return format_output(request, res, "text/uri-list", "uri-list", "uri")
    except DeletedInfrastructureException as ex:
        return return_error(request, 404, "Error Getting Inf. info: %s" % get_ex_error(ex))
    except IncorrectInfrastructureException as ex:
        return return_error(request, 404, "Error Getting Inf. info: %s" % get_ex_error(ex))
    except UnauthorizedUserException as ex:
        return return_error(request, 403, "Error Getting Inf. info: %s" % get_ex_error(ex))
    except Exception as ex:
        logger.exception("Error Getting Inf. info")
        return return_error(request, 400, "Error Getting Inf. info: %s" % get_ex_error(ex))


@router.delete("/infrastructures/{infid}",
               tags=["Infrastructures"],
               summary="Destroy infrastructure",
               response_model=Uri,
               responses=DELETE_RESPONSES)
async def destroy_infrastructure(
    request: Request,
    infid: str,
    force: bool = Query(False),
    async_call: bool = Query(False, alias="async"),
    auth: Authentication = Depends(get_auth_header)
):
    """Destroy infrastructure"""
    try:
        await run_blocking(InfrastructureManager.DestroyInfrastructure, infid, auth, force, async_call)
        return Response(status_code=200, media_type='text/plain')
    except DeletedInfrastructureException as ex:
        return return_error(request, 404, "Error Destroying Inf: %s" % get_ex_error(ex))
    except IncorrectInfrastructureException as ex:
        return return_error(request, 404, "Error Destroying Inf: %s" % get_ex_error(ex))
    except UnauthorizedUserException as ex:
        return return_error(request, 403, "Error Destroying Inf: %s" % get_ex_error(ex))
    except IncorrectStateException as ex:
        return return_error(request, 409, "Error Destroying Inf: %s" % get_ex_error(ex))
    except DisabledFunctionException as ex:
        return return_error(request, 403, "Error Destroying Inf: %s" % get_ex_error(ex))
    except Exception as ex:
        logger.exception("Error Destroying Inf")
        return return_error(request, 400, "Error Destroying Inf: %s" % get_ex_error(ex))


@router.get("/infrastructures/{infid}/{prop}",
            tags=["Infrastructures"],
            summary="Get infrastructure property",
            response_model=InfrastructureState,
            responses=STANDARD_RESPONSES)
async def get_infrastructure_property(
    request: Request,
    infid: str,
    prop: Literal["contmsg", "radl", "tosca", "state", "outputs", "data", "authorization"],
    headeronly: bool = Query(False),
    delete: bool = Query(False),
    auth: Authentication = Depends(get_auth_header)
):
    """Get infrastructure property"""
    try:
        accept = None
        if prop == "contmsg":
            res = await run_blocking(InfrastructureManager.GetInfrastructureContMsg, infid, auth, headeronly)
            return format_output(request, res, field_name=prop)
        elif prop == "radl":
            res = await run_blocking(InfrastructureManager.GetInfrastructureRADL, infid, auth)
            return format_output(request, res, field_name=prop)
        elif prop == "tosca":
            auth_checked = await run_blocking(InfrastructureManager.check_auth_data, auth)
            sel_inf = await run_blocking(InfrastructureManager.get_infrastructure, infid, auth_checked)
            if "TOSCA" in sel_inf.extra_info:
                res = sel_inf.extra_info["TOSCA"].serialize()
            else:
                raise HTTPException(status_code=403,
                                    detail="'tosca' infrastructure property is not valid in this infrastructure")
            return format_output(request, res, field_name=prop)
        elif prop == "authorization":
            res = await run_blocking(InfrastructureManager.GetInfrastructureOwners, infid, auth)
            return format_output(request, res, field_name=prop)

        # For other properties, application/json is the only supported media type
        accept = get_media_type(request, 'Accept') or ["application/json"]
        if "application/json" not in accept and "*/*" not in accept and "application/*" not in accept:
            raise HTTPException(status_code=415, detail="Unsupported Accept Media Types: %s" % accept)

        if prop == "state":
            res = await run_blocking(InfrastructureManager.GetInfrastructureState, infid, auth)
        elif prop == "outputs":
            auth_checked = await run_blocking(InfrastructureManager.check_auth_data, auth)
            sel_inf = await run_blocking(InfrastructureManager.get_infrastructure, infid, auth_checked)
            if "TOSCA" in sel_inf.extra_info:
                res = sel_inf.extra_info["TOSCA"].get_outputs(sel_inf)
            else:
                raise HTTPException(status_code=403,
                                    detail="'outputs' infrastructure property is not valid in this infrastructure")
        elif prop == "data":
            res = await run_blocking(InfrastructureManager.ExportInfrastructure, infid, delete, auth)
        else:
            raise HTTPException(status_code=404, detail="Incorrect infrastructure property")

        return format_output(request, res, default_type="application/json", field_name=prop)
    except DeletedInfrastructureException as ex:
        return return_error(request, 404, "Error Getting Inf. prop: %s" % get_ex_error(ex))
    except IncorrectInfrastructureException as ex:
        return return_error(request, 404, "Error Getting Inf. prop: %s" % get_ex_error(ex))
    except UnauthorizedUserException as ex:
        return return_error(request, 403, "Error Getting Inf. prop: %s" % get_ex_error(ex))
    except HTTPException:
        raise
    except Exception as ex:
        logger.exception("Error Getting Inf. prop")
        return return_error(request, 400, "Error Getting Inf. prop: %s" % get_ex_error(ex))


@router.post("/infrastructures/{infid}",
             tags=["Infrastructures"],
             summary="Add resources to infrastructure",
             response_model=UriList,
             responses=STANDARD_RESPONSES)
async def add_resource(
    request: Request,
    infid: str,
    auth: Authentication = Depends(authenticate_request),
    deployment: Deployment = Depends(parse_deployment),
    context: bool = Query(True)
):
    """Add resources to infrastructure"""
    try:
        remove_list = []

        if deployment.tosca_data:
            auth_checked = await run_blocking(InfrastructureManager.check_auth_data, auth)
            sel_inf = await run_blocking(InfrastructureManager.get_infrastructure, infid, auth_checked)
            # merge the current TOSCA with the new one
            if isinstance(sel_inf.extra_info.get('TOSCA'), Tosca):
                deployment.tosca_data = sel_inf.extra_info['TOSCA'].merge(deployment.tosca_data)
            remove_list, deployment.radl_data = deployment.tosca_data.to_radl(sel_inf)

        if remove_list:
            removed_vms = await run_blocking(InfrastructureManager.RemoveResource, infid, remove_list, auth, context)
            if len(remove_list) != removed_vms:
                logger.error("Error deleting resources %s (removed %s)" % (remove_list, removed_vms))

        vm_ids = await run_blocking(InfrastructureManager.AddResource, infid, deployment.radl_data, auth, context)

        # If there are no changes in the infra, launch a reconfigure
        if not remove_list and not vm_ids and context:
            await run_blocking(InfrastructureManager.Reconfigure, infid, "", auth)

        # Replace the TOSCA document
        if deployment.tosca_data:
            auth_checked = await run_blocking(InfrastructureManager.check_auth_data, auth)
            sel_inf = await run_blocking(InfrastructureManager.get_infrastructure, infid, auth_checked)
            sel_inf.extra_info['TOSCA'] = deployment.tosca_data

        res = []
        for vm_id in vm_ids:
            res.append(f"{str(request.base_url).rstrip('/')}/infrastructures/{infid}/vms/{vm_id}")

        if not vm_ids and remove_list and len(remove_list) != removed_vms:
            return return_error(request, 404,
                                "Error deleting resources %s (removed %s)" % (remove_list, removed_vms))
        else:
            extra_headers = {}
            # If we have to reconfigure the infra, return the ID for the HAProxy stickiness
            if context:
                extra_headers = {'InfID': infid}
            return format_output(request, res, "text/uri-list", "uri-list", "uri", extra_headers)
    except DeletedInfrastructureException as ex:
        return return_error(request, 404, "Error Adding resources: %s" % get_ex_error(ex))
    except IncorrectInfrastructureException as ex:
        return return_error(request, 404, "Error Adding resources: %s" % get_ex_error(ex))
    except UnauthorizedUserException as ex:
        return return_error(request, 403, "Error Adding resources: %s" % get_ex_error(ex))
    except DisabledFunctionException as ex:
        return return_error(request, 403, "Error Adding resources: %s" % get_ex_error(ex))
    except HTTPException:
        raise
    except Exception as ex:
        logger.exception("Error Adding resources")
        return return_error(request, 400, "Error Adding resources: %s" % get_ex_error(ex))


@router.put("/infrastructures/{infid}/reconfigure",
            tags=["Infrastructures"],
            summary="Reconfigure infrastructure",
            responses=STANDARD_RESPONSES)
async def reconfigure_infrastructure(
    request: Request,
    infid: str,
    auth: Authentication = Depends(authenticate_request),
    deployment: Deployment = Depends(parse_deployment),
    vm_list: Optional[str] = Query(None)
):
    """Reconfigure infrastructure"""
    try:
        vm_list_parsed = None
        if vm_list:
            try:
                vm_list_parsed = [int(vm_id) for vm_id in vm_list.split(",")]
            except Exception as ex:
                raise HTTPException(status_code=400, detail="Incorrect vm_list format.") from ex

        res = await run_blocking(InfrastructureManager.Reconfigure, infid, deployment.radl_data, auth, vm_list_parsed)
        # As we have to reconfigure the infra, return the ID for the HAProxy stickiness
        return Response(content=res, media_type='text/plain', headers={'InfID': infid})
    except DeletedInfrastructureException as ex:
        return return_error(request, 404, "Error reconfiguring infrastructure: %s" % get_ex_error(ex))
    except IncorrectInfrastructureException as ex:
        return return_error(request, 404, "Error reconfiguring infrastructure: %s" % get_ex_error(ex))
    except UnauthorizedUserException as ex:
        return return_error(request, 403, "Error reconfiguring infrastructure: %s" % get_ex_error(ex))
    except DisabledFunctionException as ex:
        return return_error(request, 403, "Error reconfiguring infrastructure: %s" % get_ex_error(ex))
    except HTTPException:
        raise
    except Exception as ex:
        logger.exception("Error reconfiguring infrastructure")
        return return_error(request, 400, "Error reconfiguring infrastructure: %s" % get_ex_error(ex))


@router.put("/infrastructures/{infid}/{op}",
            tags=["Infrastructures"],
            summary="Start or stop infrastructure",
            responses=STANDARD_RESPONSES)
async def operate_infrastructure(
    request: Request,
    infid: str,
    op: Literal["start", "stop"],
    auth: Authentication = Depends(get_auth_header)
):
    """Start or stop infrastructure"""
    try:
        if op == "start":
            res = await run_blocking(InfrastructureManager.StartInfrastructure, infid, auth)
        elif op == "stop":
            res = await run_blocking(InfrastructureManager.StopInfrastructure, infid, auth)
        else:
            raise HTTPException(status_code=404, detail="Operation not found")
        return Response(content=res, media_type='text/plain')
    except DeletedInfrastructureException as ex:
        return return_error(request, 404, "Error in %s operation: %s" % (op, get_ex_error(ex)))
    except IncorrectInfrastructureException as ex:
        return return_error(request, 404, "Error in %s operation: %s" % (op, get_ex_error(ex)))
    except UnauthorizedUserException as ex:
        return return_error(request, 403, "Error in %s operation: %s" % (op, get_ex_error(ex)))
    except DisabledFunctionException as ex:
        return return_error(request, 403, "Error in %s operation: %s" % (op, get_ex_error(ex)))
    except HTTPException:
        raise
    except Exception as ex:
        logger.exception("Error in %s operation" % op)
        return return_error(request, 400, "Error in %s operation: %s" % (op, get_ex_error(ex)))


@router.post("/infrastructures/{infid}/authorization",
             tags=["Infrastructures"],
             summary="Change infrastructure authorization",
             responses=STANDARD_RESPONSES)
async def change_infrastructure_auth(
    request: Request,
    infid: str,
    overwrite: bool = Query(False),
    auth: Authentication = Depends(authenticate_request),
    new_auth: Authentication = Depends(parse_auth)
):
    """Change infrastructure authorization"""
    try:
        await run_blocking(InfrastructureManager.ChangeInfrastructureAuth, infid, new_auth, overwrite, auth)
        return Response(status_code=200, media_type='text/plain')
    except DeletedInfrastructureException as ex:
        return return_error(request, 404, "Error modifying infrastructure owner: %s" % get_ex_error(ex))
    except IncorrectInfrastructureException as ex:
        return return_error(request, 404, "Error modifying infrastructure owners: %s" % get_ex_error(ex))
    except UnauthorizedUserException as ex:
        return return_error(request, 403, "Error modifying infrastructure owner: %s" % get_ex_error(ex))
    except DisabledFunctionException as ex:
        return return_error(request, 403, "Error modifying infrastructure owner: %s" % get_ex_error(ex))
    except HTTPException:
        raise
    except Exception as ex:
        logger.exception("Error modifying infrastructure owner.")
        return return_error(request, 400, "Error modifying infrastructure owner: %s" % get_ex_error(ex))


@router.get("/infrastructures/{infid}/vms/{vmid}",
            tags=["VMs"],
            summary="Get VM information",
            responses=STANDARD_RESPONSES)
async def get_vm_info(
    request: Request,
    infid: str,
    vmid: str,
    auth: Authentication = Depends(get_auth_header)
):
    """Get VM information"""
    try:
        radl = await run_blocking(InfrastructureManager.GetVMInfo, infid, vmid, auth)
        return format_output(request, radl, field_name="radl")
    except DeletedInfrastructureException as ex:
        return return_error(request, 404, "Error Getting VM. info: %s" % get_ex_error(ex))
    except IncorrectInfrastructureException as ex:
        return return_error(request, 404, "Error Getting VM. info: %s" % get_ex_error(ex))
    except UnauthorizedUserException as ex:
        return return_error(request, 403, "Error Getting VM. info: %s" % get_ex_error(ex))
    except DeletedVMException as ex:
        return return_error(request, 404, "Error Getting VM. info: %s" % get_ex_error(ex))
    except IncorrectVMException as ex:
        return return_error(request, 404, "Error Getting VM. info: %s" % get_ex_error(ex))
    except Exception as ex:
        logger.exception("Error Getting VM info")
        return return_error(request, 400, "Error Getting VM info: %s" % get_ex_error(ex))


@router.delete("/infrastructures/{infid}/vms/{vmid}",
               tags=["VMs"],
               summary="Remove VM from infrastructure",
               responses=STANDARD_RESPONSES)
async def remove_resource(
    request: Request,
    infid: str,
    vmid: str,
    context: bool = Query(True),
    auth: Authentication = Depends(get_auth_header)
):
    """Remove VM from infrastructure"""
    try:
        await run_blocking(InfrastructureManager.RemoveResource, infid, vmid, auth, context)
        return Response(status_code=200, media_type='text/plain')
    except DeletedInfrastructureException as ex:
        return return_error(request, 404, "Error Removing resources: %s" % get_ex_error(ex))
    except IncorrectInfrastructureException as ex:
        return return_error(request, 404, "Error Removing resources: %s" % get_ex_error(ex))
    except UnauthorizedUserException as ex:
        return return_error(request, 403, "Error Removing resources: %s" % get_ex_error(ex))
    except DeletedVMException as ex:
        return return_error(request, 404, "Error Removing resources: %s" % get_ex_error(ex))
    except IncorrectVMException as ex:
        return return_error(request, 404, "Error Removing resources: %s" % get_ex_error(ex))
    except DisabledFunctionException as ex:
        return return_error(request, 403, "Error Removing resources: %s" % get_ex_error(ex))
    except Exception as ex:
        logger.exception("Error Removing resources")
        return return_error(request, 400, "Error Removing resources: %s" % get_ex_error(ex))


@router.put("/infrastructures/{infid}/vms/{vmid}",
            tags=["VMs"],
            summary="Alter VM information",
            responses=STANDARD_RESPONSES)
async def alter_vm(
    request: Request,
    infid: str,
    vmid: str,
    auth: Authentication = Depends(authenticate_request),
    deployment: Deployment = Depends(parse_deployment)
):
    """Alter VM"""
    try:
        vm_info = await run_blocking(InfrastructureManager.AlterVM, infid, vmid, deployment.radl_data, auth)
        return format_output(request, vm_info, field_name="radl")
    except DeletedInfrastructureException as ex:
        return return_error(request, 404, "Error modifying resources: %s" % get_ex_error(ex))
    except IncorrectInfrastructureException as ex:
        return return_error(request, 404, "Error modifying resources: %s" % get_ex_error(ex))
    except UnauthorizedUserException as ex:
        return return_error(request, 403, "Error modifying resources: %s" % get_ex_error(ex))
    except DeletedVMException as ex:
        return return_error(request, 404, "Error modifying resources: %s" % get_ex_error(ex))
    except IncorrectVMException as ex:
        return return_error(request, 404, "Error modifying resources: %s" % get_ex_error(ex))
    except DisabledFunctionException as ex:
        return return_error(request, 403, "Error modifying resources: %s" % get_ex_error(ex))
    except HTTPException:
        raise
    except Exception as ex:
        logger.exception("Error modifying resources")
        return return_error(request, 400, "Error modifying resources: %s" % get_ex_error(ex))


def get_bootstrap_vm(sel_inf, vmid):
    # The creation ID is available before the VM finishes provisioning.
    return next((vm for vm in sel_inf.get_vm_list() if str(vm.creation_im_id) == str(vmid)), None)


def get_reverse_ssh_command(sel_inf, vm):
    if vm is None:
        return 'wait'
    ssh = vm.get_ssh_ansible_master(retry=False)
    if not ssh or not ssh.test_connectivity(time_out=2):
        return 'wait'
    if vm is sel_inf.vm_master or vm.isConnectedWith(sel_inf.vm_master):
        return 'true'
    return vm.get_ssh_command() or 'wait'


@router.post("/infrastructures/{infid}/vms/{vmid}/command", tags=["VMs"],
             summary="Redeem a VM reverse SSH bootstrap token", responses=STANDARD_RESPONSES)
async def redeem_vm_bootstrap(request: Request, infid: str, vmid: str,
                              authorization: Optional[str] = Header(None)):
    scheme, _, token = (authorization or '').partition(' ')
    if scheme.lower() != SSHBootstrap.AUTH_SCHEME.lower() or not token:
        logger.warning("Reverse SSH bootstrap rejected for infrastructure %s VM %s: missing token", infid, vmid)
        raise HTTPException(status_code=401, detail="Reverse SSH bootstrap token required")
    if not SSHBootstrap.valid_token(token, infid, vmid):
        logger.warning("Reverse SSH bootstrap rejected for infrastructure %s VM %s: invalid or expired token",
                       infid, vmid)
        raise HTTPException(status_code=403, detail="Invalid or expired reverse SSH bootstrap token")

    sel_inf = await run_blocking(InfrastructureList.get_infrastructure, infid)
    if sel_inf is None or sel_inf.deleted:
        logger.warning("Reverse SSH bootstrap infrastructure %s is unavailable", infid)
        raise HTTPException(status_code=404, detail="Infrastructure not found")
    vm = get_bootstrap_vm(sel_inf, vmid)
    if vm is not None and (vm.deleting or not SSHBootstrap.valid_token(token, infid, vmid, vm)):
        logger.warning("Reverse SSH bootstrap rejected for infrastructure %s VM %s: VM is deleting or token invalid",
                       infid, vmid)
        raise HTTPException(status_code=403, detail="Invalid or expired reverse SSH bootstrap token")
    info = await run_blocking(get_reverse_ssh_command, sel_inf, vm)
    response = format_output(request, info, field_name='command', extra_headers={'Cache-Control': 'no-store'})
    if vm is not None and info != 'wait':
        if sel_inf.deleted or vm.deleting or vm is not get_bootstrap_vm(sel_inf, vmid):
            raise HTTPException(status_code=404, detail="VM no longer available")
    if not SSHBootstrap.valid_token(token, infid, vmid, vm, consume=(info != 'wait')):
        logger.warning("Reverse SSH bootstrap token expired for infrastructure %s VM %s", infid, vmid)
        raise HTTPException(status_code=403, detail="Invalid or expired reverse SSH bootstrap token")
    if info == 'wait':
        logger.debug("Reverse SSH bootstrap waiting for infrastructure %s VM %s to become reachable", infid, vmid)
    elif info == 'true':
        logger.info("Reverse SSH bootstrap not needed for infrastructure %s VM %s", infid, vmid)
    else:
        logger.info("Reverse SSH command issued and bootstrap token consumed for infrastructure %s VM %s",
                    infid, vmid)
    return response


@router.get("/infrastructures/{infid}/vms/{vmid}/{prop}",
            tags=["VMs"],
            summary="Get VM property",
            responses=STANDARD_RESPONSES)
async def get_vm_property(
    request: Request,
    infid: str,
    vmid: str,
    prop: str,
    step: int = Query(1),
    auth: Authentication = Depends(get_auth_header)
):
    """Get VM property"""
    try:
        if prop == 'contmsg':
            info = await run_blocking(InfrastructureManager.GetVMContMsg, infid, vmid, auth)
        elif prop == 'command':
            auth_checked = await run_blocking(InfrastructureManager.check_auth_data, auth)
            sel_inf = await run_blocking(InfrastructureManager.get_infrastructure, infid, auth_checked)

            vm = get_bootstrap_vm(sel_inf, int(vmid))
            if step == 1:
                from IM.rest.REST import RESTServer
                if vm is not None and not RESTServer.REST_URL:
                    raise HTTPException(status_code=503, detail="Reverse SSH bootstrap URL is not configured")
                info = SSHBootstrap.issue_script(RESTServer.REST_URL, vm) if vm is not None else None
            elif step == 2:
                info = await run_blocking(get_reverse_ssh_command, sel_inf, vm)
            else:
                info = None
            if info is not None:
                return format_output(request, info, field_name=prop, extra_headers={'Cache-Control': 'no-store'})
        else:
            info = await run_blocking(InfrastructureManager.GetVMProperty, infid, vmid, prop, auth)

        if info is None:
            raise HTTPException(status_code=404, detail="Incorrect property %s for VM ID %s" % (prop, vmid))
        else:
            return format_output(request, info, field_name=prop)
    except DeletedInfrastructureException as ex:
        return return_error(request, 404, "Error Getting VM. property: %s" % get_ex_error(ex))
    except IncorrectInfrastructureException as ex:
        return return_error(request, 404, "Error Getting VM. property: %s" % get_ex_error(ex))
    except UnauthorizedUserException as ex:
        return return_error(request, 403, "Error Getting VM. property: %s" % get_ex_error(ex))
    except DeletedVMException as ex:
        return return_error(request, 404, "Error Getting VM. property: %s" % get_ex_error(ex))
    except IncorrectVMException as ex:
        return return_error(request, 404, "Error Getting VM. property: %s" % get_ex_error(ex))
    except HTTPException:
        raise
    except Exception as ex:
        logger.exception("Error Getting VM property")
        return return_error(request, 400, "Error Getting VM property: %s" % get_ex_error(ex))


@router.put("/infrastructures/{infid}/vms/{vmid}/{op}",
            tags=["VMs"],
            summary="Start, stop or reboot VM",
            responses=STANDARD_RESPONSES)
async def operate_vm(
    request: Request,
    infid: str,
    vmid: str,
    op: Literal["start", "stop", "reboot"],
    auth: Authentication = Depends(get_auth_header)
):
    """Start, stop or reboot VM"""
    try:
        if op == "start":
            res = await run_blocking(InfrastructureManager.StartVM, infid, vmid, auth)
        elif op == "stop":
            res = await run_blocking(InfrastructureManager.StopVM, infid, vmid, auth)
        elif op == "reboot":
            res = await run_blocking(InfrastructureManager.RebootVM, infid, vmid, auth)
        else:
            raise HTTPException(status_code=404, detail="Operation not found")
        return Response(content=res, media_type='text/plain')
    except DeletedInfrastructureException as ex:
        return return_error(request, 404, "Error in %s op in VM: %s" % (op, get_ex_error(ex)))
    except IncorrectInfrastructureException as ex:
        return return_error(request, 404, "Error in %s op in VM: %s" % (op, get_ex_error(ex)))
    except UnauthorizedUserException as ex:
        return return_error(request, 403, "Error in %s op in VM: %s" % (op, get_ex_error(ex)))
    except DeletedVMException as ex:
        return return_error(request, 404, "Error in %s op in VM: %s" % (op, get_ex_error(ex)))
    except IncorrectVMException as ex:
        return return_error(request, 404, "Error in %s op in VM: %s" % (op, get_ex_error(ex)))
    except DisabledFunctionException as ex:
        return return_error(request, 403, "Error in %s op in VM: %s" % (op, get_ex_error(ex)))
    except HTTPException:
        raise
    except Exception as ex:
        logger.exception("Error in %s op in VM" % op)
        return return_error(request, 400, "Error in %s op in VM: %s" % (op, get_ex_error(ex)))


@router.put("/infrastructures/{infid}/vms/{vmid}/disks/{disknum}/snapshot",
            tags=["VMs"],
            summary="Create disk snapshot",
            responses=STANDARD_RESPONSES)
async def create_disk_snapshot(
    request: Request,
    infid: str,
    vmid: str,
    disknum: int,
    image_name: str = Query(...),
    auto_delete: bool = Query(False),
    auth: Authentication = Depends(get_auth_header)
):
    """Create disk snapshot"""
    try:
        res = await run_blocking(InfrastructureManager.CreateDiskSnapshot,
                                 infid, vmid, disknum, image_name, auto_delete, auth)
        return Response(content=res, media_type='text/plain')
    except DeletedInfrastructureException as ex:
        return return_error(request, 404, "Error creating snapshot: %s" % get_ex_error(ex))
    except IncorrectInfrastructureException as ex:
        return return_error(request, 404, "Error creating snapshot: %s" % get_ex_error(ex))
    except UnauthorizedUserException as ex:
        return return_error(request, 403, "Error creating snapshot: %s" % get_ex_error(ex))
    except DeletedVMException as ex:
        return return_error(request, 404, "Error creating snapshot: %s" % get_ex_error(ex))
    except IncorrectVMException as ex:
        return return_error(request, 404, "Error creating snapshot: %s" % get_ex_error(ex))
    except DisabledFunctionException as ex:
        return return_error(request, 403, "Error creating snapshot: %s" % get_ex_error(ex))
    except Exception as ex:
        logger.exception("Error creating snapshot")
        return return_error(request, 400, "Error creating snapshot: %s" % get_ex_error(ex))
