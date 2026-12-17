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
# GNU General Public Licenslast_updatee for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
'''
Class to contact with an OpenID server
'''
import requests
import requests.auth
import time
from urllib.parse import urlsplit
from .JWT import JWT


class OpenIDClient(object):

    ISSUER_CONFIG_CACHE = {}
    DEFAULT_TIMEOUT = 10

    @staticmethod
    def _validate_issuer_url(url):
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("OIDC issuer must be an absolute HTTPS URL")
        if parsed.query or parsed.fragment:
            raise ValueError("OIDC issuer URL must not contain query or fragment")
        return parsed

    @staticmethod
    def _validate_endpoint(url, issuer_origin):
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("OIDC endpoint must be an absolute HTTPS URL")
        if parsed.fragment:
            raise ValueError("OIDC endpoint URL must not contain a fragment")
        endpoint_origin = (parsed.scheme, parsed.hostname, parsed.port or 443)
        if endpoint_origin != issuer_origin:
            raise ValueError("OIDC endpoint must use the configured issuer HTTPS origin")
        return url

    @staticmethod
    def get_openid_configuration(iss, verify_ssl=True):
        try:
            issuer = OpenIDClient._validate_issuer_url(iss)
            cache_key = (iss, verify_ssl)
            if cache_key in OpenIDClient.ISSUER_CONFIG_CACHE:
                return OpenIDClient.ISSUER_CONFIG_CACHE[cache_key]
            url = "%s/.well-known/openid-configuration" % iss.rstrip("/")
            resp = requests.request("GET", url, verify=verify_ssl, timeout=OpenIDClient.DEFAULT_TIMEOUT,
                                    allow_redirects=False)
            if resp.status_code != 200:
                return {"error": "Code: %d. Message: %s." % (resp.status_code, resp.text)}
            metadata = resp.json()
            if metadata.get("issuer") != iss:
                return {"error": "OIDC discovery issuer does not match the requested issuer"}
            issuer_origin = (issuer.scheme, issuer.hostname, issuer.port or 443)
            for name in ("userinfo_endpoint", "introspection_endpoint"):
                metadata[name] = OpenIDClient._validate_endpoint(metadata[name], issuer_origin)
            # Cache only validated endpoints.
            OpenIDClient.ISSUER_CONFIG_CACHE[cache_key] = {
                "userinfo_endpoint": metadata["userinfo_endpoint"],
                "introspection_endpoint": metadata["introspection_endpoint"]
            }
            return metadata
        except Exception as ex:
            return {"error": str(ex)}

    @staticmethod
    def get_user_info_request(token, verify_ssl=True):
        """
        Get a the user info from a token
        """
        try:
            decoded_token = JWT().get_info(token)
            headers = {'Authorization': 'Bearer %s' % token}
            conf = OpenIDClient.get_openid_configuration(decoded_token['iss'], verify_ssl=verify_ssl)
            resp = requests.request("GET", conf["userinfo_endpoint"], verify=verify_ssl,
                                    headers=headers, timeout=OpenIDClient.DEFAULT_TIMEOUT)
            if resp.status_code != 200:
                return False, "Code: %d. Message: %s." % (resp.status_code, resp.text)
            return True, resp.json()
        except Exception as ex:
            return False, str(ex)

    @staticmethod
    def get_token_introspection(token, issuer, client_id, client_secret, verify_ssl=True):
        """
        Get token introspection
        """
        try:
            decoded_token = JWT().get_info(token)
            if not issuer:
                issuer = decoded_token['iss']
            conf = OpenIDClient.get_openid_configuration(issuer, verify_ssl=verify_ssl)
            params = {'token': token, 'token_type_hint': 'access_token'}
            resp = requests.request("POST", conf["introspection_endpoint"],
                                    headers={'Content-Type': 'application/x-www-form-urlencoded'},
                                    auth=requests.auth.HTTPBasicAuth(client_id, client_secret),
                                    verify=verify_ssl, timeout=OpenIDClient.DEFAULT_TIMEOUT, data=params)
            if resp.status_code != 200:
                return False, "Code: %d. Message: %s." % (resp.status_code, resp.text)
            return True, resp.json()
        except Exception as ex:
            return False, str(ex)

    @staticmethod
    def is_access_token_expired(token):
        """
        Check if the current access token is expired
        """
        if token:
            try:
                decoded_token = JWT().get_info(token)
                now = int(time.time())
                expires = int(decoded_token['exp'])
                validity = expires - now
                if validity < 0:
                    return True, "Token expired"
                else:
                    return False, "Valid Token for %d seconds" % validity
            except Exception:
                return True, "Error getting token info"
        else:
            return True, "No token specified"
