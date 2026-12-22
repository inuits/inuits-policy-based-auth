import pytest

from flask import Flask
from inuits_policy_based_auth.authentication.policies.token_based_policies.authlib_flask_oauth2_policy import (
    AuthlibFlaskOauth2Policy,
)
from inuits_policy_based_auth.authentication.policies.token_based_policies.tenant_token_roles_policy import (
    TenantTokenRolesPolicy,
)
from inuits_policy_based_auth.contexts import UserContext
from logging import getLogger
from werkzeug.exceptions import Unauthorized

ISSUER = "https://idp.test/realms/test"
API_KEY_HEADER = {"Authorization": "Bearer elk_not-a-jwt"}


def api_key_user_context():
    user_context = UserContext()
    user_context.id = "partner@example.org"
    user_context.auth_objects.add_key_value_pair("api_key", "TOK-1")
    return user_context


def oauth2_policy():
    return AuthlibFlaskOauth2Policy(
        getLogger(__name__), {"id": "sub"}, ISSUER, "unused", [ISSUER]
    )


def test_oauth2_steps_aside_when_an_api_key_authenticated_the_request():
    with Flask(__name__).test_request_context(headers=API_KEY_HEADER):
        user_context = oauth2_policy().authenticate(api_key_user_context(), None)

    assert user_context.id == "partner@example.org"
    assert user_context.auth_objects.get("token") is None


def test_oauth2_still_rejects_a_bearer_that_is_not_a_jwt():
    with Flask(__name__).test_request_context(headers=API_KEY_HEADER):
        with pytest.raises(Unauthorized):
            oauth2_policy().authenticate(UserContext(), None)


def test_token_roles_step_aside_when_an_api_key_authenticated_the_request():
    user_context = TenantTokenRolesPolicy({"roles": "roles"}).authenticate(
        api_key_user_context(), None
    )

    assert user_context.x_tenant.roles == []


def test_token_roles_still_require_a_token():
    with pytest.raises(Unauthorized):
        TenantTokenRolesPolicy({"roles": "roles"}).authenticate(UserContext(), None)
