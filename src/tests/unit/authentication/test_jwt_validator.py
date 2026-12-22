import pytest

from inuits_policy_based_auth.authentication.policies.token_based_policies.authlib_flask_oauth2_policy import (
    JWTValidator,
    ValidatorException,
)
from joserfc import jwt
from joserfc.jwk import RSAKey
from logging import getLogger
from time import time

ISSUER = "https://idp.test/realms/test"
KEY = RSAKey.generate_key(2048)
PUBLIC_KEY = "".join(KEY.as_pem(private=False).decode().strip().splitlines()[1:-1])


def token_issued_by(client_id):
    claims = {"iss": ISSUER, "sub": "user", "azp": client_id, "exp": int(time()) + 60}
    return jwt.encode({"alg": "RS256"}, claims, KEY)


def validator(allowed_client_ids=None):
    return JWTValidator(
        getLogger(__name__),
        ISSUER,
        PUBLIC_KEY,
        [ISSUER],
        allowed_client_ids=allowed_client_ids,
    )


def test_accepts_any_client_when_no_client_ids_are_configured():
    assert validator().authenticate_token(token_issued_by("any-client"))


def test_accepts_a_token_from_an_allowed_client():
    token = token_issued_by("env-frontend")
    assert validator(["env-frontend", "env-service"]).authenticate_token(token)


def test_rejects_a_token_from_a_client_that_is_not_allowed():
    token = token_issued_by("other-env-frontend")
    with pytest.raises(ValidatorException):
        validator(["env-frontend", "env-service"]).authenticate_token(token)


def test_accepts_a_token_from_a_client_matching_an_allowed_prefix():
    token = token_issued_by("partner_jan_example.org")
    assert validator(["env-frontend", "partner_*"]).authenticate_token(token)


def test_a_prefix_only_matches_the_start_of_the_client_id():
    token = token_issued_by("evil_partner_jan")
    with pytest.raises(ValidatorException):
        validator(["env-frontend", "partner_*"]).authenticate_token(token)


def test_an_asterisk_without_a_prefix_is_not_a_wildcard_for_every_client():
    token = token_issued_by("any-client")
    with pytest.raises(ValidatorException):
        validator(["env-frontend", "*"]).authenticate_token(token)
